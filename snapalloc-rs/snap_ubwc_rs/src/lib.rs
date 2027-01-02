// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! `#![no_std]` zero-alloc UBWC/UBWCP policy & tile/meta alignment hotpath for
//! SnapAlloc (`UBWCPolicy.cpp`) and Gralloc (`gr_ubwcp_utils.cpp`) on SM8735
//! (Snapdragon 8s Gen 4 / Adreno 825 / ARMv9.2-A).
//!
//! Design invariants:
//! - Strictly `#![no_std]` (under `feature = "standalone"`), zero heap allocations.
//! - Strictly 0 SVE/SVE2, 0 runtime `getauxval`: AArch64 NEON (`+neon`) and
//!   HW CRC32C (`+crc`) are gated purely on compile-time `target_feature`
//!   provided by `yasvara_hw_rust_defaults`.
//! - All arithmetic is overflow-checked against `i32::MAX` / `u32::MAX` / `u64::MAX`.

#![cfg_attr(feature = "standalone", no_std)]
#![allow(clippy::missing_safety_doc)]

use core::sync::atomic::{AtomicU64, Ordering};

#[cfg(feature = "standalone")]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    #[cfg(target_arch = "aarch64")]
    // SAFETY: `brk #1` is an intentional unrecoverable hardware trap to abort
    // immediately on panic instead of unwinding or spinning.
    unsafe {
        core::arch::asm!("brk #1", options(noreturn, nomem, nostack));
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        extern "C" {
            fn abort() -> !;
        }
        // SAFETY: `abort` is a standard C runtime function that never returns.
        unsafe {
            abort();
        }
    }
}

// ---------------------------------------------------------------------------
// Constants matching SnapAlloc / QTI Gralloc / SM8735 mmm_color_fmt.h
// ---------------------------------------------------------------------------

pub const PAGE_ALIGN_4K: u32 = 4096;
pub const INTERLACE_WIDTH_MAX: u32 = 1920;
pub const INTERLACE_HEIGHT_MAX: u32 = 1920;
pub const INTERLACE_MB_PER_FRAME_MAX: u64 = (1920 * 1088) / 256;

// vendor_qti_hardware_display_common_PixelFormat
pub const FMT_RGBA_8888: u32 = 0x1;
pub const FMT_RGBX_8888: u32 = 0x2;
pub const FMT_RGB_888: u32 = 0x3;
pub const FMT_RGB_565: u32 = 0x4;
pub const FMT_BGRA_8888: u32 = 0x5;
pub const FMT_RGBA_5551: u32 = 0x6;
pub const FMT_RGBA_4444: u32 = 0x7;
pub const FMT_YCRCB_420_SP: u32 = 0x11;
pub const FMT_RGBA_FP16: u32 = 0x16;
pub const FMT_RGBA_1010102: u32 = 0x2B;
pub const FMT_DEPTH_16: u32 = 0x30;
pub const FMT_DEPTH_24: u32 = 0x31;
pub const FMT_DEPTH_24_STENCIL_8: u32 = 0x32;
pub const FMT_DEPTH_32F: u32 = 0x33;
pub const FMT_DEPTH_32F_STENCIL_8: u32 = 0x34;
pub const FMT_STENCIL_8: u32 = 0x35;
pub const FMT_YCBCR_P010: u32 = 0x36;
pub const FMT_R_8: u32 = 0x38;
pub const FMT_YCBCR_420_SP: u32 = 0x109;
pub const FMT_BGR_565: u32 = 0x115;
pub const FMT_TP10: u32 = 0x7FA3_0C09;

// Gralloc HAL formats for UBWCP
pub const HAL_FMT_RGBA_8888: i32 = 0x1;
pub const HAL_FMT_YCBCR_P010: i32 = 0x36;
pub const HAL_FMT_NV12_ENCODEABLE: i32 = 0x102;
pub const HAL_FMT_YCBCR_420_P010_UBWC: i32 = 0x124;
pub const HAL_FMT_YCBCR_420_TP10_UBWC: i32 = 0x7FA3_0C09;

// vendor_qti_hardware_display_common_BufferUsage
pub const USAGE_CPU_READ_MASK: u64 = 0xF;
pub const USAGE_CPU_WRITE_MASK: u64 = 0xF << 4;
pub const USAGE_CPU_ACCESS_MASK: u64 = USAGE_CPU_READ_MASK | USAGE_CPU_WRITE_MASK;
pub const USAGE_GPU_TEXTURE: u64 = 1 << 8;
pub const USAGE_GPU_RENDER_TARGET: u64 = 1 << 9;
pub const USAGE_COMPOSER_CLIENT_TARGET: u64 = 1 << 12;
pub const USAGE_CAMERA_OUTPUT: u64 = 1 << 17;
pub const USAGE_HW_IMAGE_ENCODER: u64 = 1 << 27;
pub const USAGE_QTI_ALLOC_UBWC: u64 = 1 << 28;
pub const USAGE_QTI_PRIVATE_ALLOC_UBWC_PI: u64 = 1u64 << 49;
pub const USAGE_GRALLOC_PRIVATE_NO_UBWC_P: u64 = 1u64 << 54;
pub const USAGE_QTI_ALLOC_UBWC_4R: u64 = 1u64 << 55;
pub const USAGE_QTI_ALLOC_UBWC_L_2_TO_1: u64 = 1u64 << 57;
pub const USAGE_QTI_ALLOC_UBWC_L_8_TO_5: u64 = 1u64 << 59;

// vendor_qti_hardware_display_common_PixelFormatModifier
pub const MOD_NONE: u32 = 0;
pub const MOD_UBWC_FLEX: u32 = 5;
pub const MOD_UBWC_FLEX_2_BATCH: u32 = 6;
pub const MOD_UBWC_FLEX_4_BATCH: u32 = 7;
pub const MOD_UBWC_FLEX_8_BATCH: u32 = 8;
pub const MOD_4R: u32 = 12;
pub const MOD_EXPLICIT_UBWC: u32 = 13;

// vendor_qti_hardware_display_common_Compression
pub const COMP_NONE: u32 = 0;
pub const COMP_QTI_UBWC: u32 = 10;
pub const COMP_QTI_UBWC_LOSSY_8_TO_5: u32 = 11;
pub const COMP_QTI_UBWC_LOSSY_2_TO_1: u32 = 12;

// enum mmm_color_fmts from SM8735 mmm_color_fmt.h
pub const MMM_COLOR_FMT_NV12: i32 = 0;
pub const MMM_COLOR_FMT_NV21: i32 = 1;
pub const MMM_COLOR_FMT_NV12_UBWC: i32 = 2;
pub const MMM_COLOR_FMT_NV12_BPP10_UBWC: i32 = 3;
pub const MMM_COLOR_FMT_RGBA8888: i32 = 4;
pub const MMM_COLOR_FMT_RGBA8888_UBWC: i32 = 5;
pub const MMM_COLOR_FMT_RGBA1010102_UBWC: i32 = 6;
pub const MMM_COLOR_FMT_RGB565_UBWC: i32 = 7;
pub const MMM_COLOR_FMT_P010_UBWC: i32 = 8;
pub const MMM_COLOR_FMT_P010: i32 = 9;
pub const MMM_COLOR_FMT_P010_512: i32 = 10;
pub const MMM_COLOR_FMT_NV12_512: i32 = 11;
pub const MMM_COLOR_FMT_RGBA16161616F_UBWC: i32 = 12;
pub const MMM_COLOR_FMT_RGBA8888_L_8_5_UBWC: i32 = 13;
pub const MMM_COLOR_FMT_RGBA8888_L_2_1_UBWC: i32 = 14;
pub const MMM_COLOR_FMT_NV124R_UBWC: i32 = 15;

// Decision / Status codes matching include/yasvara_snap_ubwc_rs.h
pub const YAS_UBWC_ALLOC_DENY: u32 = 0;
pub const YAS_UBWC_ALLOC_ALLOW: u32 = 1;
pub const YAS_UBWC_ALLOC_NEED_GPU_CHECK: u32 = 2;

pub const YAS_UBWC_LAYOUT_OK: i32 = 0;
pub const YAS_UBWC_LAYOUT_UNSUPPORTED: i32 = 1;
pub const YAS_UBWC_LAYOUT_BAD_VALUE: i32 = 2;
pub const YAS_UBWC_LAYOUT_OVERFLOW: i32 = 3;
pub const YAS_UBWC_LAYOUT_FALLBACK_GPU: i32 = 4;

pub const YAS_UBWCP_FMT_RGBA8888: i32 = 0;
pub const YAS_UBWCP_FMT_NV12: i32 = 1;
pub const YAS_UBWCP_FMT_TP10: i32 = 2;
pub const YAS_UBWCP_FMT_P010: i32 = 3;
pub const YAS_UBWCP_FMT_NUM_FORMATS: i32 = 7;

// ---------------------------------------------------------------------------
// C ABI Structs
// ---------------------------------------------------------------------------

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct YasUbwcTileSpec {
    pub data_stride_align: u32,
    pub data_scanline_align: u32,
    pub uv_stride_align: u32,
    pub uv_scanline_align: u32,
    pub tile_width: u32,
    pub tile_height: u32,
    pub uv_tile_width: u32,
    pub uv_tile_height: u32,
    pub meta_stride_align: u32,
    pub meta_scanline_align: u32,
    pub size_align: u32,
    pub bpp: u8,
    pub is_yuv: u8,
    pub is_ubwc: u8,
    pub _pad: u8,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct YasUbwcPlaneMetrics {
    pub data_stride_bytes: u32,
    pub data_scanlines: u32,
    pub data_size_bytes: u32,
    pub data_offset_bytes: u32,
    pub meta_stride_bytes: u32,
    pub meta_scanlines: u32,
    pub meta_size_bytes: u32,
    pub meta_offset_bytes: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct YasUbwcLayoutResult {
    pub mmm_color_format: i32,
    pub base_plane_count: u32,
    pub alloc_size_bytes: u32,
    pub layout_size_bytes: u32,
    pub aligned_width_bytes: u32,
    pub aligned_height: u32,
    pub effective_height: u32,
    pub batch_size: u32,
    pub planes: [YasUbwcPlaneMetrics; 2],
}

// ---------------------------------------------------------------------------
// Hardware CRC32C (AArch64 `+crc`) + Compile-time Castagnoli Table Fallback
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

/// Scalar Castagnoli CRC32C over 32-bit word (matches AArch64 `__crc32cw`).
#[inline]
pub const fn crc32c_u32_scalar(mut crc: u32, v: u32) -> u32 {
    let bytes = v.to_le_bytes();
    let mut i = 0usize;
    while i < 4 {
        crc = (crc >> 8) ^ CRC32C_TABLE[((crc as u8) ^ bytes[i]) as usize];
        i += 1;
    }
    crc
}

/// Scalar Castagnoli CRC32C over 64-bit word (matches AArch64 `__crc32cd`).
#[inline]
pub const fn crc32c_u64_scalar(mut crc: u32, v: u64) -> u32 {
    let bytes = v.to_le_bytes();
    let mut i = 0usize;
    while i < 8 {
        crc = (crc >> 8) ^ CRC32C_TABLE[((crc as u8) ^ bytes[i]) as usize];
        i += 1;
    }
    crc
}

/// Computes standard Castagnoli CRC32C over arbitrary bytes (used in tests & hashing).
#[inline]
pub fn crc32c_bytes(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    let mut i = 0usize;
    #[cfg(all(target_arch = "aarch64", target_feature = "crc"))]
    {
        use core::arch::aarch64::{__crc32cb, __crc32cd, __crc32cw};
        while i + 8 <= data.len() {
            let v = u64::from_le_bytes([
                data[i],
                data[i + 1],
                data[i + 2],
                data[i + 3],
                data[i + 4],
                data[i + 5],
                data[i + 6],
                data[i + 7],
            ]);
            // SAFETY: Compile-time `target_feature = "crc"` guaranteed by `yasvara_hw_rust_defaults`.
            crc = unsafe { __crc32cd(crc, v) };
            i += 8;
        }
        if i + 4 <= data.len() {
            let v = u32::from_le_bytes([data[i], data[i + 1], data[i + 2], data[i + 3]]);
            crc = unsafe { __crc32cw(crc, v) };
            i += 4;
        }
        while i < data.len() {
            crc = unsafe { __crc32cb(crc, data[i]) };
            i += 1;
        }
    }
    #[cfg(not(all(target_arch = "aarch64", target_feature = "crc")))]
    {
        while i < data.len() {
            crc = (crc >> 8) ^ CRC32C_TABLE[((crc as u8) ^ data[i]) as usize];
            i += 1;
        }
    }
    !crc
}

/// Hardware-accelerated CRC32C hash for `(format, usage_sig, modifier, ubwc_disabled)`.
#[inline(always)]
pub fn crc32c_policy_key(format: u32, usage_sig: u16, modifier: u32, ubwc_disabled: bool) -> u32 {
    let packed_meta = ((usage_sig as u64) << 32) | ((modifier as u64) << 1) | (ubwc_disabled as u64);
    #[cfg(all(target_arch = "aarch64", target_feature = "crc"))]
    {
        use core::arch::aarch64::{__crc32cd, __crc32cw};
        // SAFETY: Compile-time `target_feature = "crc"` guaranteed by `yasvara_hw_rust_defaults`.
        unsafe {
            let h = __crc32cw(0xFFFF_FFFF, format);
            __crc32cd(h, packed_meta)
        }
    }
    #[cfg(not(all(target_arch = "aarch64", target_feature = "crc")))]
    {
        let h = crc32c_u32_scalar(0xFFFF_FFFF, format);
        crc32c_u64_scalar(h, packed_meta)
    }
}

// ---------------------------------------------------------------------------
// Lock-Free O(1) HW-CRC32C Format+Usage Policy Cache (512 bytes in .bss)
// ---------------------------------------------------------------------------

const CACHE_SLOTS: usize = 64;
const CACHE_MASK: usize = CACHE_SLOTS - 1;

// Exact 56-bit packed entry inside AtomicU64 (0 collision risk, 0 torn reads):
//   bits  0..32 : format (u32)
//   bits 32..44 : usage_sig (12 bits)
//   bits 44..50 : modifier (6 bits, cached when modifier < 64)
//   bit  50     : ubwc_disabled (1 bit)
//   bit  51     : valid (1 bit)
//   bits 52..56 : decision (4 bits)
const CACHE_VALID_BIT: u64 = 1u64 << 51;
const CACHE_KEY_MASK: u64 = (1u64 << 52) - 1;

static POLICY_CACHE: [AtomicU64; CACHE_SLOTS] = [const { AtomicU64::new(0) }; CACHE_SLOTS];

#[inline(always)]
const fn pack_usage_sig(usage: u64) -> u16 {
    let mut sig = 0u16;
    if (usage & USAGE_CPU_ACCESS_MASK) != 0 {
        sig |= 1 << 0;
    }
    if (usage & (USAGE_GPU_TEXTURE | USAGE_GPU_RENDER_TARGET)) != 0 {
        sig |= 1 << 1;
    }
    if (usage & USAGE_COMPOSER_CLIENT_TARGET) != 0 {
        sig |= 1 << 2;
    }
    if (usage & USAGE_QTI_ALLOC_UBWC) != 0 {
        sig |= 1 << 3;
    }
    if (usage & USAGE_QTI_PRIVATE_ALLOC_UBWC_PI) != 0 {
        sig |= 1 << 4;
    }
    if (usage & USAGE_QTI_ALLOC_UBWC_4R) != 0 {
        sig |= 1 << 5;
    }
    if (usage & USAGE_QTI_ALLOC_UBWC_L_2_TO_1) != 0 {
        sig |= 1 << 6;
    }
    if (usage & USAGE_QTI_ALLOC_UBWC_L_8_TO_5) != 0 {
        sig |= 1 << 7;
    }
    if (usage & USAGE_CAMERA_OUTPUT) != 0 {
        sig |= 1 << 8;
    }
    if (usage & USAGE_GRALLOC_PRIVATE_NO_UBWC_P) != 0 {
        sig |= 1 << 9;
    }
    if (usage & USAGE_HW_IMAGE_ENCODER) != 0 {
        sig |= 1 << 10;
    }
    sig
}

#[inline(always)]
const fn pack_cache_key(format: u32, usage_sig: u16, modifier: u32, ubwc_disabled: bool) -> u64 {
    (format as u64)
        | ((usage_sig as u64) << 32)
        | (((modifier & 0x3F) as u64) << 44)
        | ((ubwc_disabled as u64) << 50)
        | CACHE_VALID_BIT
}

// ---------------------------------------------------------------------------
// Static SM8735 UBWC v4/v5 Format Traits & Tile Lookup Tables
// ---------------------------------------------------------------------------

/// Matches `SnapUtils.cpp` `IsAstc(format)`.
#[inline(always)]
pub const fn is_astc(format: u32) -> bool {
    (format >= 0x93B0 && format <= 0x93BD) || (format >= 0x93D0 && format <= 0x93DD)
}

/// Matches `SnapUtils.cpp` `IsTileRendered(format)`.
#[inline(always)]
pub const fn is_tile_rendered(format: u32) -> bool {
    matches!(
        format,
        FMT_DEPTH_16
            | FMT_DEPTH_24
            | FMT_DEPTH_24_STENCIL_8
            | FMT_DEPTH_32F
            | FMT_DEPTH_32F_STENCIL_8
            | FMT_STENCIL_8
    )
}

/// Matches `SnapUtils.cpp` `IsUbwcSupported(format)` exactly.
#[inline(always)]
pub const fn is_ubwc_supported_format(format: u32) -> bool {
    matches!(
        format,
        FMT_RGBA_8888
            | FMT_RGBX_8888
            | FMT_RGBA_FP16
            | FMT_YCBCR_P010
            | FMT_YCBCR_420_SP
            | FMT_YCRCB_420_SP
            | FMT_TP10
            | FMT_RGBA_1010102
            | FMT_BGR_565
            | FMT_DEPTH_16
            | FMT_DEPTH_24
            | FMT_DEPTH_32F
            | FMT_DEPTH_32F_STENCIL_8
            | FMT_STENCIL_8
    )
}

/// Matches `SnapUtils.cpp` `IsYuv(format)` for UBWC-relevant formats.
#[inline(always)]
pub const fn is_yuv_format(format: u32) -> bool {
    matches!(
        format,
        FMT_YCBCR_420_SP | FMT_YCRCB_420_SP | FMT_YCBCR_P010 | FMT_TP10
    )
}

/// Matches `SnapUtils.cpp` `IsRgb(format)` for UBWC-relevant formats.
#[inline(always)]
pub const fn is_rgb_format(format: u32) -> bool {
    matches!(
        format,
        FMT_RGBA_8888
            | FMT_RGBX_8888
            | FMT_RGBA_FP16
            | FMT_RGBA_1010102
            | FMT_RGB_565
            | FMT_BGR_565
            | FMT_BGRA_8888
            | FMT_RGB_888
            | FMT_RGBA_5551
            | FMT_RGBA_4444
            | FMT_R_8
    )
}

/// Static SM8735 UBWC v4/v5 tile & alignment specification table (const, zero-alloc).
pub const SPEC_RGBA8888_UBWC: YasUbwcTileSpec = YasUbwcTileSpec {
    data_stride_align: 256,
    data_scanline_align: 16,
    uv_stride_align: 0,
    uv_scanline_align: 0,
    tile_width: 16,
    tile_height: 4,
    uv_tile_width: 0,
    uv_tile_height: 0,
    meta_stride_align: 64,
    meta_scanline_align: 16,
    size_align: PAGE_ALIGN_4K,
    bpp: 4,
    is_yuv: 0,
    is_ubwc: 1,
    _pad: 0,
};

pub const SPEC_RGBA1010102_UBWC: YasUbwcTileSpec = SPEC_RGBA8888_UBWC;

pub const SPEC_RGB565_UBWC: YasUbwcTileSpec = YasUbwcTileSpec {
    data_stride_align: 256,
    data_scanline_align: 16,
    uv_stride_align: 0,
    uv_scanline_align: 0,
    tile_width: 16,
    tile_height: 4,
    uv_tile_width: 0,
    uv_tile_height: 0,
    meta_stride_align: 64,
    meta_scanline_align: 16,
    size_align: PAGE_ALIGN_4K,
    bpp: 2,
    is_yuv: 0,
    is_ubwc: 1,
    _pad: 0,
};

pub const SPEC_RGBA_FP16_UBWC: YasUbwcTileSpec = YasUbwcTileSpec {
    data_stride_align: 256,
    data_scanline_align: 16,
    uv_stride_align: 0,
    uv_scanline_align: 0,
    tile_width: 8,
    tile_height: 4,
    uv_tile_width: 0,
    uv_tile_height: 0,
    meta_stride_align: 64,
    meta_scanline_align: 16,
    size_align: PAGE_ALIGN_4K,
    bpp: 8,
    is_yuv: 0,
    is_ubwc: 1,
    _pad: 0,
};

pub const SPEC_NV12_UBWC: YasUbwcTileSpec = YasUbwcTileSpec {
    data_stride_align: 128,
    data_scanline_align: 32,
    uv_stride_align: 128,
    uv_scanline_align: 32,
    tile_width: 32,
    tile_height: 8,
    uv_tile_width: 16,
    uv_tile_height: 8,
    meta_stride_align: 64,
    meta_scanline_align: 16,
    size_align: PAGE_ALIGN_4K,
    bpp: 1,
    is_yuv: 1,
    is_ubwc: 1,
    _pad: 0,
};

pub const SPEC_NV12_4R_UBWC: YasUbwcTileSpec = YasUbwcTileSpec {
    data_stride_align: 256,
    data_scanline_align: 16,
    uv_stride_align: 256,
    uv_scanline_align: 16,
    tile_width: 64,
    tile_height: 4,
    uv_tile_width: 32,
    uv_tile_height: 4,
    meta_stride_align: 64,
    meta_scanline_align: 16,
    size_align: PAGE_ALIGN_4K,
    bpp: 1,
    is_yuv: 1,
    is_ubwc: 1,
    _pad: 0,
};

pub const SPEC_P010_UBWC: YasUbwcTileSpec = YasUbwcTileSpec {
    data_stride_align: 256,
    data_scanline_align: 16,
    uv_stride_align: 256,
    uv_scanline_align: 16,
    tile_width: 32,
    tile_height: 4,
    uv_tile_width: 16,
    uv_tile_height: 4,
    meta_stride_align: 64,
    meta_scanline_align: 16,
    size_align: PAGE_ALIGN_4K,
    bpp: 2,
    is_yuv: 1,
    is_ubwc: 1,
    _pad: 0,
};

pub const SPEC_TP10_UBWC: YasUbwcTileSpec = YasUbwcTileSpec {
    data_stride_align: 256,
    data_scanline_align: 16,
    uv_stride_align: 256,
    uv_scanline_align: 16,
    tile_width: 48,
    tile_height: 4,
    uv_tile_width: 24,
    uv_tile_height: 4,
    meta_stride_align: 64,
    meta_scanline_align: 16,
    size_align: PAGE_ALIGN_4K,
    bpp: 2,
    is_yuv: 1,
    is_ubwc: 1,
    _pad: 0,
};

#[inline]
pub const fn lookup_tile_spec(format: u32, modifier: u32) -> Option<YasUbwcTileSpec> {
    match format {
        FMT_RGBA_8888 | FMT_RGBX_8888 => Some(SPEC_RGBA8888_UBWC),
        FMT_RGBA_1010102 => Some(SPEC_RGBA1010102_UBWC),
        FMT_RGB_565 | FMT_BGR_565 => Some(SPEC_RGB565_UBWC),
        FMT_RGBA_FP16 => Some(SPEC_RGBA_FP16_UBWC),
        FMT_YCBCR_420_SP => {
            if modifier == MOD_4R {
                Some(SPEC_NV12_4R_UBWC)
            } else {
                Some(SPEC_NV12_UBWC)
            }
        }
        FMT_YCBCR_P010 => Some(SPEC_P010_UBWC),
        FMT_TP10 => Some(SPEC_TP10_UBWC),
        _ => None,
    }
}

/// Maps `(format, usage, modifier)` to SM8735 `mmm_color_fmts` when UBWC is enabled.
/// Matches `MmmColorFormatMapper::MapPixelFormatWithMmmColorFormat(..., ubwc_enabled = true)`.
#[inline]
pub const fn map_mmm_color_format_ubwc(
    format: u32,
    usage: u64,
    modifier: u32,
    lossy_supported: bool,
    include_4r: bool,
) -> i32 {
    match format {
        FMT_RGBA_8888 | FMT_RGBX_8888 => {
            if lossy_supported {
                if (usage & USAGE_QTI_ALLOC_UBWC_L_8_TO_5) != 0 {
                    return MMM_COLOR_FMT_RGBA8888_L_8_5_UBWC;
                }
                if (usage & USAGE_QTI_ALLOC_UBWC_L_2_TO_1) != 0 {
                    return MMM_COLOR_FMT_RGBA8888_L_2_1_UBWC;
                }
            }
            MMM_COLOR_FMT_RGBA8888_UBWC
        }
        FMT_RGBA_1010102 => MMM_COLOR_FMT_RGBA1010102_UBWC,
        FMT_BGR_565 | FMT_RGB_565 => MMM_COLOR_FMT_RGB565_UBWC,
        FMT_RGBA_FP16 => MMM_COLOR_FMT_RGBA16161616F_UBWC,
        FMT_YCBCR_P010 => MMM_COLOR_FMT_P010_UBWC,
        FMT_YCBCR_420_SP => {
            if include_4r && modifier == MOD_4R {
                MMM_COLOR_FMT_NV124R_UBWC
            } else {
                MMM_COLOR_FMT_NV12_UBWC
            }
        }
        FMT_YCRCB_420_SP => MMM_COLOR_FMT_NV21,
        FMT_TP10 => MMM_COLOR_FMT_NV12_BPP10_UBWC,
        _ => -1,
    }
}

// ---------------------------------------------------------------------------
// Overflow-Safe Scalar + ARM64 NEON Batch Plane/Tile Alignment Math
// ---------------------------------------------------------------------------

#[inline(always)]
pub const fn align_up_u64(val: u64, align: u64) -> Option<u64> {
    if align == 0 {
        return None;
    }
    if align.is_power_of_two() {
        let mask = align - 1;
        match val.checked_add(mask) {
            Some(v) => Some(v & !mask),
            None => None,
        }
    } else {
        let rem = val % align;
        if rem == 0 {
            Some(val)
        } else {
            val.checked_add(align - rem)
        }
    }
}

#[inline(always)]
pub const fn align_up_u32(val: u32, align: u32) -> Option<u32> {
    if align == 0 {
        return None;
    }
    if align.is_power_of_two() {
        let mask = align - 1;
        match val.checked_add(mask) {
            Some(v) => Some(v & !mask),
            None => None,
        }
    } else {
        let rem = val % align;
        if rem == 0 {
            Some(val)
        } else {
            val.checked_add(align - rem)
        }
    }
}

#[inline(always)]
pub const fn roundup_div_u32(val: u32, div: u32) -> Option<u32> {
    if div == 0 {
        return None;
    }
    match val.checked_add(div - 1) {
        Some(v) => Some(v / div),
        None => None,
    }
}

#[inline(always)]
pub const fn roundup_div_u64(val: u64, div: u64) -> Option<u64> {
    if div == 0 {
        return None;
    }
    match val.checked_add(div - 1) {
        Some(v) => Some(v / div),
        None => None,
    }
}

/// Scalar batch power-of-two alignment for 4 lanes (parity reference).
#[inline]
pub fn align_pow2_x4_scalar(vals: [u32; 4], aligns: [u32; 4]) -> Option<[u32; 4]> {
    let mut out = [0u32; 4];
    let mut i = 0usize;
    while i < 4 {
        let a = aligns[i];
        if a == 0 || !a.is_power_of_two() {
            return None;
        }
        let mask = a - 1;
        out[i] = vals[i].checked_add(mask)? & !mask;
        i += 1;
    }
    Some(out)
}

/// ARM64 NEON batch power-of-two alignment for 4 lanes (`uint32x4_t`).
#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
#[inline]
unsafe fn align_pow2_x4_neon_impl(vals: [u32; 4], aligns: [u32; 4]) -> Option<[u32; 4]> {
    use core::arch::aarch64::*;
    let masks = [
        aligns[0].wrapping_sub(1),
        aligns[1].wrapping_sub(1),
        aligns[2].wrapping_sub(1),
        aligns[3].wrapping_sub(1),
    ];
    // Overflow guard: every lane must satisfy `val <= u32::MAX - mask`.
    if vals[0] > u32::MAX - masks[0]
        || vals[1] > u32::MAX - masks[1]
        || vals[2] > u32::MAX - masks[2]
        || vals[3] > u32::MAX - masks[3]
    {
        return None;
    }
    let v_vals = vld1q_u32(vals.as_ptr());
    let v_masks = vld1q_u32(masks.as_ptr());
    let v_sum = vaddq_u32(v_vals, v_masks);
    let v_res = vandq_u32(v_sum, vmvnq_u32(v_masks));
    let mut out = [0u32; 4];
    vst1q_u32(out.as_mut_ptr(), v_res);
    Some(out)
}

/// Dispatches 4-lane power-of-two alignment to NEON on AArch64 (`+neon`) or scalar on host.
#[inline]
pub fn align_pow2_x4(vals: [u32; 4], aligns: [u32; 4]) -> Option<[u32; 4]> {
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    {
        if !aligns[0].is_power_of_two()
            || !aligns[1].is_power_of_two()
            || !aligns[2].is_power_of_two()
            || !aligns[3].is_power_of_two()
        {
            return None;
        }
        // SAFETY: Compile-time `target_feature = "neon"` guaranteed by `yasvara_hw_rust_defaults`.
        unsafe { align_pow2_x4_neon_impl(vals, aligns) }
    }
    #[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
    {
        align_pow2_x4_scalar(vals, aligns)
    }
}

/// Scalar batch 4K-aligned plane sizes for 4 planes (`[d0, m0, d1, m1]`),
/// rejecting any product or aligned size exceeding `i32::MAX` (matching `UBWCPolicy.cpp`
/// `OVERFLOW_ERR_RETURN` on `int32_t`).
#[inline]
pub fn plane_sizes_4k_x4_scalar(strides: [u32; 4], scanlines: [u32; 4]) -> Option<[u32; 4]> {
    let mut out = [0u32; 4];
    let mut i = 0usize;
    while i < 4 {
        let prod = (strides[i] as u64).checked_mul(scanlines[i] as u64)?;
        if prod > i32::MAX as u64 {
            return None;
        }
        let aligned = align_up_u64(prod, PAGE_ALIGN_4K as u64)?;
        if aligned > i32::MAX as u64 {
            return None;
        }
        out[i] = aligned as u32;
        i += 1;
    }
    Some(out)
}

/// ARM64 NEON batch 4K-aligned plane sizes for 4 planes using widening `vmull_u32` /
/// `vmull_high_u32` + `uint64x2_t` 4K alignment.
#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
#[inline]
unsafe fn plane_sizes_4k_x4_neon_impl(strides: [u32; 4], scanlines: [u32; 4]) -> Option<[u32; 4]> {
    use core::arch::aarch64::*;
    let v_st = vld1q_u32(strides.as_ptr());
    let v_sc = vld1q_u32(scanlines.as_ptr());

    let prod_lo = vmull_u32(vget_low_u32(v_st), vget_low_u32(v_sc));
    let prod_hi = vmull_high_u32(v_st, v_sc);

    let v_mask = vdupq_n_u64((PAGE_ALIGN_4K - 1) as u64);
    let v_inv = vdupq_n_u64(!((PAGE_ALIGN_4K - 1) as u64));

    let aligned_lo = vandq_u64(vaddq_u64(prod_lo, v_mask), v_inv);
    let aligned_hi = vandq_u64(vaddq_u64(prod_hi, v_mask), v_inv);

    let mut lo = [0u64; 2];
    let mut hi = [0u64; 2];
    vst1q_u64(lo.as_mut_ptr(), aligned_lo);
    vst1q_u64(hi.as_mut_ptr(), aligned_hi);

    let max_i32 = i32::MAX as u64;
    if lo[0] > max_i32 || lo[1] > max_i32 || hi[0] > max_i32 || hi[1] > max_i32 {
        return None;
    }
    // Also verify raw products did not wrap `u64` (impossible for u32*u32) or exceed i32::MAX
    // before alignment (already guaranteed since `aligned >= prod` when `aligned <= i32::MAX`).
    Some([lo[0] as u32, lo[1] as u32, hi[0] as u32, hi[1] as u32])
}

/// Dispatches 4-plane 4K size computation to NEON on AArch64 (`+neon`) or scalar on host.
#[inline]
pub fn plane_sizes_4k_x4(strides: [u32; 4], scanlines: [u32; 4]) -> Option<[u32; 4]> {
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    {
        // SAFETY: Compile-time `target_feature = "neon"` guaranteed by `yasvara_hw_rust_defaults`.
        unsafe { plane_sizes_4k_x4_neon_impl(strides, scanlines) }
    }
    #[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
    {
        plane_sizes_4k_x4_scalar(strides, scanlines)
    }
}

// ---------------------------------------------------------------------------
// Core Policy & Layout Logic (Pure Rust)
// ---------------------------------------------------------------------------

#[inline]
pub const fn check_ubwc_alloc_uncached(
    format: u32,
    usage: u64,
    modifier: u32,
    ubwc_disabled: bool,
) -> u32 {
    if ubwc_disabled {
        return YAS_UBWC_ALLOC_DENY;
    }
    if modifier == MOD_EXPLICIT_UBWC {
        return YAS_UBWC_ALLOC_ALLOW;
    }
    if format == FMT_R_8 {
        return YAS_UBWC_ALLOC_DENY;
    }

    let mut enable = (usage & (USAGE_QTI_ALLOC_UBWC | USAGE_QTI_PRIVATE_ALLOC_UBWC_PI)) != 0;
    if is_tile_rendered(format) {
        enable = true;
    }
    if is_ubwc_supported_format(format) && (usage & USAGE_COMPOSER_CLIENT_TARGET) != 0 {
        enable = true;
    }
    if !enable || is_astc(format) || (usage & USAGE_CPU_ACCESS_MASK) != 0 {
        return YAS_UBWC_ALLOC_DENY;
    }
    if (usage & (USAGE_GPU_TEXTURE | USAGE_GPU_RENDER_TARGET)) != 0 {
        return YAS_UBWC_ALLOC_NEED_GPU_CHECK;
    }
    YAS_UBWC_ALLOC_ALLOW
}

#[inline]
pub fn check_ubwc_alloc_cached(
    format: u32,
    usage: u64,
    modifier: u32,
    ubwc_disabled: bool,
) -> u32 {
    if modifier >= 64 {
        return check_ubwc_alloc_uncached(format, usage, modifier, ubwc_disabled);
    }
    let usage_sig = pack_usage_sig(usage);
    let key = pack_cache_key(format, usage_sig, modifier, ubwc_disabled);
    let idx = (crc32c_policy_key(format, usage_sig, modifier, ubwc_disabled) as usize) & CACHE_MASK;

    let cached = POLICY_CACHE[idx].load(Ordering::Relaxed);
    if (cached & CACHE_KEY_MASK) == key {
        return ((cached >> 52) & 0xF) as u32;
    }

    let decision = check_ubwc_alloc_uncached(format, usage, modifier, ubwc_disabled);
    let entry = key | (((decision as u64) & 0xF) << 52);
    POLICY_CACHE[idx].store(entry, Ordering::Relaxed);
    decision
}

#[inline]
pub const fn ubwc_scheme(format: u32, usage: u64, lossy_supported: bool) -> u32 {
    if lossy_supported && (format == FMT_RGBA_8888 || format == FMT_RGBX_8888) {
        if (usage & USAGE_QTI_ALLOC_UBWC_L_8_TO_5) != 0 {
            return COMP_QTI_UBWC_LOSSY_8_TO_5;
        }
        if (usage & USAGE_QTI_ALLOC_UBWC_L_2_TO_1) != 0 {
            return COMP_QTI_UBWC_LOSSY_2_TO_1;
        }
    }
    if (usage & (USAGE_QTI_ALLOC_UBWC | USAGE_QTI_PRIVATE_ALLOC_UBWC_PI)) != 0 {
        return COMP_QTI_UBWC;
    }
    COMP_NONE
}

#[inline]
pub const fn ubwc_batch_size(modifier: u32) -> i32 {
    match modifier {
        MOD_UBWC_FLEX => 16,
        MOD_UBWC_FLEX_2_BATCH => 2,
        MOD_UBWC_FLEX_4_BATCH => 4,
        MOD_UBWC_FLEX_8_BATCH => 8,
        _ => 1,
    }
}

#[inline]
const fn is_ubwc_flex_modifier(modifier: u32) -> bool {
    matches!(
        modifier,
        MOD_UBWC_FLEX | MOD_UBWC_FLEX_2_BATCH | MOD_UBWC_FLEX_4_BATCH | MOD_UBWC_FLEX_8_BATCH
    )
}

#[inline]
pub const fn meta_plane_size(
    width: u64,
    height: u64,
    block_width: u32,
    block_height: u32,
    stride_align: u64,
    scanline_align: u64,
    size_align: u64,
) -> u64 {
    if block_width == 0 || block_height == 0 || stride_align == 0 || scanline_align == 0 || size_align == 0 {
        return 0;
    }
    let Some(tiles_x) = roundup_div_u64(width, block_width as u64) else {
        return 0;
    };
    let Some(tiles_y) = roundup_div_u64(height, block_height as u64) else {
        return 0;
    };
    let Some(meta_w) = align_up_u64(tiles_x, stride_align) else {
        return 0;
    };
    let Some(meta_h) = align_up_u64(tiles_y, scanline_align) else {
        return 0;
    };
    let Some(prod) = meta_w.checked_mul(meta_h) else {
        return 0;
    };
    match align_up_u64(prod, size_align) {
        Some(sz) => sz,
        None => 0,
    }
}

#[inline]
pub const fn align_plane_size(
    width: u64,
    height: u64,
    bpp: u32,
    stride_align: u64,
    scanline_align: u64,
    size_align: u64,
) -> u64 {
    if bpp == 0 || stride_align == 0 || scanline_align == 0 || size_align == 0 {
        return 0;
    }
    let Some(row_bytes) = width.checked_mul(bpp as u64) else {
        return 0;
    };
    let Some(stride) = align_up_u64(row_bytes, stride_align) else {
        return 0;
    };
    let Some(scanlines) = align_up_u64(height, scanline_align) else {
        return 0;
    };
    let Some(prod) = stride.checked_mul(scanlines) else {
        return 0;
    };
    match align_up_u64(prod, size_align) {
        Some(sz) => sz,
        None => 0,
    }
}

/// Computes `MMM_COLOR_FMT_*` data/meta strides & scanlines + total buffer size for SM8735.
pub fn compute_ubwc_layout(
    format: u32,
    usage: u64,
    modifier: u32,
    width: u32,
    height: u32,
    bpp: u32,
    interlaced: bool,
    lossy_supported: bool,
    include_4r: bool,
) -> Result<YasUbwcLayoutResult, i32> {
    if lossy_supported
        && (usage & USAGE_COMPOSER_CLIENT_TARGET) != 0
        && (usage & (USAGE_QTI_ALLOC_UBWC_L_8_TO_5 | USAGE_QTI_ALLOC_UBWC_L_2_TO_1)) != 0
    {
        return Err(YAS_UBWC_LAYOUT_UNSUPPORTED);
    }

    let mmm_fmt = map_mmm_color_format_ubwc(format, usage, modifier, lossy_supported, include_4r);
    if mmm_fmt < 0 {
        return Err(YAS_UBWC_LAYOUT_FALLBACK_GPU);
    }

    if width == 0 || height == 0 {
        return Err(YAS_UBWC_LAYOUT_BAD_VALUE);
    }

    let eff_height = if interlaced {
        height.checked_add(1).ok_or(YAS_UBWC_LAYOUT_OVERFLOW)? >> 1
    } else {
        height
    };
    if eff_height == 0 {
        return Err(YAS_UBWC_LAYOUT_BAD_VALUE);
    }

    let batch_size = ubwc_batch_size(modifier) as u32;
    let mut res = YasUbwcLayoutResult {
        mmm_color_format: mmm_fmt,
        base_plane_count: 0,
        alloc_size_bytes: 0,
        layout_size_bytes: 0,
        aligned_width_bytes: 0,
        aligned_height: 0,
        effective_height: eff_height,
        batch_size,
        planes: [YasUbwcPlaneMetrics::default(); 2],
    };

    match mmm_fmt {
        // --- Single-plane RGB UBWC formats (FrameFX Luwes/Lapis/Kelir + UI) ---
        MMM_COLOR_FMT_RGBA8888_UBWC
        | MMM_COLOR_FMT_RGBA8888_L_8_5_UBWC
        | MMM_COLOR_FMT_RGBA8888_L_2_1_UBWC
        | MMM_COLOR_FMT_RGBA1010102_UBWC
        | MMM_COLOR_FMT_RGB565_UBWC
        | MMM_COLOR_FMT_RGBA16161616F_UBWC => {
            let (fmt_bpp, tile_w, tile_h) = match mmm_fmt {
                MMM_COLOR_FMT_RGB565_UBWC => (2u32, 16u32, 4u32),
                MMM_COLOR_FMT_RGBA16161616F_UBWC => (8u32, 8u32, 4u32),
                _ => (4u32, 16u32, 4u32),
            };

            let raw_row = width.checked_mul(fmt_bpp).ok_or(YAS_UBWC_LAYOUT_OVERFLOW)?;
            let data_h_input = if mmm_fmt == MMM_COLOR_FMT_RGBA8888_L_2_1_UBWC {
                eff_height / 2
            } else {
                eff_height
            };
            let meta_w_tiles = roundup_div_u32(width, tile_w).ok_or(YAS_UBWC_LAYOUT_OVERFLOW)?;
            let meta_h_tiles = roundup_div_u32(eff_height, tile_h).ok_or(YAS_UBWC_LAYOUT_OVERFLOW)?;

            // Batch align all 4 dimensions in one NEON vector:
            // [data_stride, data_scanlines, meta_stride, meta_scanlines]
            let aligned = align_pow2_x4(
                [raw_row, data_h_input, meta_w_tiles, meta_h_tiles],
                [256, 16, 64, 16],
            )
            .ok_or(YAS_UBWC_LAYOUT_OVERFLOW)?;

            let data_stride = aligned[0];
            let data_scanlines = aligned[1];
            let meta_stride = aligned[2];
            let meta_scanlines = aligned[3];

            // Pre-check matching UBWCPolicy.cpp:
            // OVERFLOW_ERR_RETURN(GetRgbStride(fmt, width) * bpp, GetRgbScanlines(fmt, height), MUL)
            if bpp > 0 {
                let full_h_in = if mmm_fmt == MMM_COLOR_FMT_RGBA8888_L_2_1_UBWC {
                    height / 2
                } else {
                    height
                };
                let full_scanlines = align_up_u32(full_h_in, 16).ok_or(YAS_UBWC_LAYOUT_OVERFLOW)?;
                let sb = (data_stride as u64)
                    .checked_mul(bpp as u64)
                    .ok_or(YAS_UBWC_LAYOUT_OVERFLOW)?;
                let check = sb
                    .checked_mul(full_scanlines as u64)
                    .ok_or(YAS_UBWC_LAYOUT_OVERFLOW)?;
                if check > i32::MAX as u64 {
                    return Err(YAS_UBWC_LAYOUT_OVERFLOW);
                }
            }

            let sizes = plane_sizes_4k_x4(
                [data_stride, meta_stride, 0, 0],
                [data_scanlines, meta_scanlines, 0, 0],
            )
            .ok_or(YAS_UBWC_LAYOUT_OVERFLOW)?;
            let data_size = sizes[0];
            let meta_size = sizes[1];

            let total_plane = (meta_size as u64)
                .checked_add(data_size as u64)
                .ok_or(YAS_UBWC_LAYOUT_OVERFLOW)?;
            if total_plane > i32::MAX as u64 {
                return Err(YAS_UBWC_LAYOUT_OVERFLOW);
            }
            let total_aligned =
                align_up_u64(total_plane, PAGE_ALIGN_4K as u64).ok_or(YAS_UBWC_LAYOUT_OVERFLOW)?;
            let alloc_sz = if is_ubwc_flex_modifier(modifier) {
                total_aligned
                    .checked_mul(batch_size as u64)
                    .ok_or(YAS_UBWC_LAYOUT_OVERFLOW)?
            } else {
                total_aligned
            };
            if alloc_sz > i32::MAX as u64 {
                return Err(YAS_UBWC_LAYOUT_OVERFLOW);
            }

            res.base_plane_count = 1;
            res.planes[0] = YasUbwcPlaneMetrics {
                data_stride_bytes: data_stride,
                data_scanlines,
                data_size_bytes: data_size,
                data_offset_bytes: meta_size,
                meta_stride_bytes: meta_stride,
                meta_scanlines,
                meta_size_bytes: meta_size,
                meta_offset_bytes: 0,
            };
            res.alloc_size_bytes = alloc_sz as u32;
            res.layout_size_bytes = if is_ubwc_flex_modifier(modifier) {
                alloc_sz as u32
            } else {
                total_plane as u32
            };
            res.aligned_width_bytes = data_stride;
            res.aligned_height = data_scanlines;
            Ok(res)
        }

        // --- Two-plane YUV UBWC formats (NV12, NV12_4R, P010, TP10) ---
        MMM_COLOR_FMT_NV12_UBWC
        | MMM_COLOR_FMT_NV124R_UBWC
        | MMM_COLOR_FMT_P010_UBWC
        | MMM_COLOR_FMT_NV12_BPP10_UBWC => {
            let (y_stride, uv_stride) = match mmm_fmt {
                MMM_COLOR_FMT_NV12_UBWC => {
                    let s = align_up_u32(width, 128).ok_or(YAS_UBWC_LAYOUT_OVERFLOW)?;
                    (s, s)
                }
                MMM_COLOR_FMT_NV124R_UBWC => {
                    let s = align_up_u32(width, 256).ok_or(YAS_UBWC_LAYOUT_OVERFLOW)?;
                    (s, s)
                }
                MMM_COLOR_FMT_P010_UBWC => {
                    let w2 = width.checked_mul(2).ok_or(YAS_UBWC_LAYOUT_OVERFLOW)?;
                    let s = align_up_u32(w2, 256).ok_or(YAS_UBWC_LAYOUT_OVERFLOW)?;
                    (s, s)
                }
                MMM_COLOR_FMT_NV12_BPP10_UBWC => {
                    // MMM_COLOR_FMT_ALIGN(width, 192), then ALIGN(stride * 4 / 3, 256)
                    let s192 = align_up_u32(width, 192).ok_or(YAS_UBWC_LAYOUT_OVERFLOW)?;
                    let s43 = ((s192 as u64) * 4) / 3;
                    if s43 > u32::MAX as u64 {
                        return Err(YAS_UBWC_LAYOUT_OVERFLOW);
                    }
                    let s = align_up_u32(s43 as u32, 256).ok_or(YAS_UBWC_LAYOUT_OVERFLOW)?;
                    (s, s)
                }
                _ => return Err(YAS_UBWC_LAYOUT_UNSUPPORTED),
            };

            let (y_sc_align, uv_sc_align, y_tw, y_th, uv_tw, uv_th) = match mmm_fmt {
                MMM_COLOR_FMT_NV12_UBWC => (32u32, 32u32, 32u32, 8u32, 16u32, 8u32),
                MMM_COLOR_FMT_NV124R_UBWC => (16u32, 16u32, 64u32, 4u32, 32u32, 4u32),
                MMM_COLOR_FMT_P010_UBWC => (16u32, 16u32, 32u32, 4u32, 16u32, 4u32),
                MMM_COLOR_FMT_NV12_BPP10_UBWC => (16u32, 16u32, 48u32, 4u32, 24u32, 4u32),
                _ => return Err(YAS_UBWC_LAYOUT_UNSUPPORTED),
            };

            // Pre-check matching UBWCPolicy.cpp:
            // OVERFLOW_ERR_RETURN(GetYStride(fmt, width) * bpp, GetYScanlines(fmt, height), MUL)
            if bpp > 0 {
                let full_y_sc = align_up_u32(height, y_sc_align).ok_or(YAS_UBWC_LAYOUT_OVERFLOW)?;
                let sb = (y_stride as u64)
                    .checked_mul(bpp as u64)
                    .ok_or(YAS_UBWC_LAYOUT_OVERFLOW)?;
                let check = sb
                    .checked_mul(full_y_sc as u64)
                    .ok_or(YAS_UBWC_LAYOUT_OVERFLOW)?;
                if check > i32::MAX as u64 {
                    return Err(YAS_UBWC_LAYOUT_OVERFLOW);
                }
            }

            let half_w = width.checked_add(1).ok_or(YAS_UBWC_LAYOUT_OVERFLOW)? >> 1;
            let half_h = eff_height.checked_add(1).ok_or(YAS_UBWC_LAYOUT_OVERFLOW)? >> 1;

            let y_meta_w_raw = roundup_div_u32(width, y_tw).ok_or(YAS_UBWC_LAYOUT_OVERFLOW)?;
            let uv_meta_w_raw = roundup_div_u32(half_w, uv_tw).ok_or(YAS_UBWC_LAYOUT_OVERFLOW)?;
            let y_meta_h_raw = roundup_div_u32(eff_height, y_th).ok_or(YAS_UBWC_LAYOUT_OVERFLOW)?;
            let uv_meta_h_raw = roundup_div_u32(half_h, uv_th).ok_or(YAS_UBWC_LAYOUT_OVERFLOW)?;

            // Batch align 4 scanline/meta-height values in one NEON vector:
            // [y_scanlines, uv_scanlines, y_meta_scanlines, uv_meta_scanlines]
            let aligned_h = align_pow2_x4(
                [eff_height, half_h, y_meta_h_raw, uv_meta_h_raw],
                [y_sc_align, uv_sc_align, 16, 16],
            )
            .ok_or(YAS_UBWC_LAYOUT_OVERFLOW)?;

            // Batch align meta strides alongside [y_meta_stride, uv_meta_stride, 64, 64]
            let aligned_meta_w = align_pow2_x4([y_meta_w_raw, uv_meta_w_raw, 0, 0], [64, 64, 64, 64])
                .ok_or(YAS_UBWC_LAYOUT_OVERFLOW)?;

            let y_scanlines = aligned_h[0];
            let uv_scanlines = aligned_h[1];
            let y_meta_scanlines = aligned_h[2];
            let uv_meta_scanlines = aligned_h[3];
            let y_meta_stride = aligned_meta_w[0];
            let uv_meta_stride = aligned_meta_w[1];

            // Compute all 4 plane sizes in one NEON call: [y_data, y_meta, uv_data, uv_meta]
            let sizes = plane_sizes_4k_x4(
                [y_stride, y_meta_stride, uv_stride, uv_meta_stride],
                [y_scanlines, y_meta_scanlines, uv_scanlines, uv_meta_scanlines],
            )
            .ok_or(YAS_UBWC_LAYOUT_OVERFLOW)?;

            let y_data_size = sizes[0];
            let y_meta_size = sizes[1];
            let uv_data_size = sizes[2];
            let uv_meta_size = sizes[3];

            let y_total = (y_meta_size as u64)
                .checked_add(y_data_size as u64)
                .ok_or(YAS_UBWC_LAYOUT_OVERFLOW)?;
            let uv_total = (uv_meta_size as u64)
                .checked_add(uv_data_size as u64)
                .ok_or(YAS_UBWC_LAYOUT_OVERFLOW)?;
            let layout_total = y_total
                .checked_add(uv_total)
                .ok_or(YAS_UBWC_LAYOUT_OVERFLOW)?;
            if layout_total > i32::MAX as u64 {
                return Err(YAS_UBWC_LAYOUT_OVERFLOW);
            }

            // Match MMM_COLOR_FMT_BUFFER_SIZE exact behavior for NV12_UBWC & NV124R_UBWC:
            // When width <= 1920 && eff_height <= 1920 && (width * eff_height) / 256 <= 8160,
            // mmm_color_fmt.h computes two half-height interlaced fields * 2.
            let mmm_buf_size: u64 = if (mmm_fmt == MMM_COLOR_FMT_NV12_UBWC
                || mmm_fmt == MMM_COLOR_FMT_NV124R_UBWC)
                && width <= INTERLACE_WIDTH_MAX
                && eff_height <= INTERLACE_HEIGHT_MAX
                && ((width as u64) * (eff_height as u64)) / 256 <= INTERLACE_MB_PER_FRAME_MAX
            {
                let f_h = (eff_height + 1) >> 1;
                let f_half_h = (f_h + 1) >> 1;
                let fy_mh_raw = roundup_div_u32(f_h, y_th).ok_or(YAS_UBWC_LAYOUT_OVERFLOW)?;
                let fuv_mh_raw = roundup_div_u32(f_half_h, uv_th).ok_or(YAS_UBWC_LAYOUT_OVERFLOW)?;
                let f_aligned_h = align_pow2_x4(
                    [f_h, f_half_h, fy_mh_raw, fuv_mh_raw],
                    [y_sc_align, uv_sc_align, 16, 16],
                )
                .ok_or(YAS_UBWC_LAYOUT_OVERFLOW)?;
                let f_sizes = plane_sizes_4k_x4(
                    [y_stride, y_meta_stride, uv_stride, uv_meta_stride],
                    [f_aligned_h[0], f_aligned_h[2], f_aligned_h[1], f_aligned_h[3]],
                )
                .ok_or(YAS_UBWC_LAYOUT_OVERFLOW)?;
                let field_sum = (f_sizes[0] as u64) + (f_sizes[1] as u64) + (f_sizes[2] as u64) + (f_sizes[3] as u64);
                let doubled = field_sum.checked_mul(2).ok_or(YAS_UBWC_LAYOUT_OVERFLOW)?;
                align_up_u64(doubled, PAGE_ALIGN_4K as u64).ok_or(YAS_UBWC_LAYOUT_OVERFLOW)?
            } else {
                align_up_u64(layout_total, PAGE_ALIGN_4K as u64).ok_or(YAS_UBWC_LAYOUT_OVERFLOW)?
            };

            let alloc_sz = if is_ubwc_flex_modifier(modifier) {
                mmm_buf_size
                    .checked_mul(batch_size as u64)
                    .ok_or(YAS_UBWC_LAYOUT_OVERFLOW)?
            } else {
                mmm_buf_size
            };
            if alloc_sz > i32::MAX as u64 {
                return Err(YAS_UBWC_LAYOUT_OVERFLOW);
            }

            res.base_plane_count = 2;
            res.planes[0] = YasUbwcPlaneMetrics {
                data_stride_bytes: y_stride,
                data_scanlines: y_scanlines,
                data_size_bytes: y_data_size,
                data_offset_bytes: y_meta_size,
                meta_stride_bytes: y_meta_stride,
                meta_scanlines: y_meta_scanlines,
                meta_size_bytes: y_meta_size,
                meta_offset_bytes: 0,
            };
            res.planes[1] = YasUbwcPlaneMetrics {
                data_stride_bytes: uv_stride,
                data_scanlines: uv_scanlines,
                data_size_bytes: uv_data_size,
                data_offset_bytes: (y_total as u32) + uv_meta_size,
                meta_stride_bytes: uv_meta_stride,
                meta_scanlines: uv_meta_scanlines,
                meta_size_bytes: uv_meta_size,
                meta_offset_bytes: y_total as u32,
            };
            res.alloc_size_bytes = alloc_sz as u32;
            res.layout_size_bytes = if is_ubwc_flex_modifier(modifier) {
                alloc_sz as u32
            } else {
                layout_total as u32
            };
            res.aligned_width_bytes = y_stride;
            res.aligned_height = y_scanlines;
            Ok(res)
        }

        // --- Linear NV21 mapped by MmmColorFormatMapper (YCrCb_420_SP) ---
        MMM_COLOR_FMT_NV21 => {
            let y_stride = align_up_u32(width, 128).ok_or(YAS_UBWC_LAYOUT_OVERFLOW)?;
            let half_h = eff_height.checked_add(1).ok_or(YAS_UBWC_LAYOUT_OVERFLOW)? >> 1;
            let y_scanlines = align_up_u32(eff_height, 32).ok_or(YAS_UBWC_LAYOUT_OVERFLOW)?;
            let uv_scanlines = align_up_u32(half_h, 16).ok_or(YAS_UBWC_LAYOUT_OVERFLOW)?;

            if bpp > 0 {
                let full_y_sc = align_up_u32(height, 32).ok_or(YAS_UBWC_LAYOUT_OVERFLOW)?;
                let check = (y_stride as u64)
                    .checked_mul(bpp as u64)
                    .and_then(|v| v.checked_mul(full_y_sc as u64))
                    .ok_or(YAS_UBWC_LAYOUT_OVERFLOW)?;
                if check > i32::MAX as u64 {
                    return Err(YAS_UBWC_LAYOUT_OVERFLOW);
                }
            }

            let y_plane_raw = (y_stride as u64)
                .checked_mul(y_scanlines as u64)
                .ok_or(YAS_UBWC_LAYOUT_OVERFLOW)?;
            let uv_plane_raw = (y_stride as u64)
                .checked_mul(uv_scanlines as u64)
                .ok_or(YAS_UBWC_LAYOUT_OVERFLOW)?;
            let raw_sum = y_plane_raw
                .checked_add(uv_plane_raw)
                .ok_or(YAS_UBWC_LAYOUT_OVERFLOW)?;
            let alloc_sz =
                align_up_u64(raw_sum, PAGE_ALIGN_4K as u64).ok_or(YAS_UBWC_LAYOUT_OVERFLOW)?;

            let sizes = plane_sizes_4k_x4([y_stride, 0, y_stride, 0], [y_scanlines, 0, uv_scanlines, 0])
                .ok_or(YAS_UBWC_LAYOUT_OVERFLOW)?;
            let layout_total = (sizes[0] as u64)
                .checked_add(sizes[2] as u64)
                .ok_or(YAS_UBWC_LAYOUT_OVERFLOW)?;
            if alloc_sz > i32::MAX as u64 || layout_total > i32::MAX as u64 {
                return Err(YAS_UBWC_LAYOUT_OVERFLOW);
            }

            res.base_plane_count = 2;
            res.planes[0] = YasUbwcPlaneMetrics {
                data_stride_bytes: y_stride,
                data_scanlines: y_scanlines,
                data_size_bytes: sizes[0],
                data_offset_bytes: 0,
                meta_stride_bytes: 0,
                meta_scanlines: 0,
                meta_size_bytes: 0,
                meta_offset_bytes: 0,
            };
            res.planes[1] = YasUbwcPlaneMetrics {
                data_stride_bytes: y_stride,
                data_scanlines: uv_scanlines,
                data_size_bytes: sizes[2],
                data_offset_bytes: sizes[0],
                meta_stride_bytes: 0,
                meta_scanlines: 0,
                meta_size_bytes: 0,
                meta_offset_bytes: sizes[0],
            };
            res.alloc_size_bytes = alloc_sz as u32;
            res.layout_size_bytes = layout_total as u32;
            res.aligned_width_bytes = y_stride;
            res.aligned_height = y_scanlines;
            Ok(res)
        }

        _ => Err(YAS_UBWC_LAYOUT_FALLBACK_GPU),
    }
}

// ---------------------------------------------------------------------------
// Gralloc UBWCP Logic (`gr_ubwcp_utils.cpp`)
// ---------------------------------------------------------------------------

#[inline]
pub const fn map_ubwcp_hal_format(hal_format: i32) -> i32 {
    match hal_format {
        HAL_FMT_RGBA_8888 => YAS_UBWCP_FMT_RGBA8888,
        HAL_FMT_NV12_ENCODEABLE => YAS_UBWCP_FMT_NV12,
        HAL_FMT_YCBCR_420_TP10_UBWC => YAS_UBWCP_FMT_TP10,
        HAL_FMT_YCBCR_P010 | HAL_FMT_YCBCR_420_P010_UBWC => YAS_UBWCP_FMT_P010,
        _ => YAS_UBWCP_FMT_NUM_FORMATS,
    }
}

#[inline]
pub const fn is_ubwcp_format(hal_format: i32) -> bool {
    matches!(
        hal_format,
        HAL_FMT_NV12_ENCODEABLE
            | HAL_FMT_RGBA_8888
            | HAL_FMT_YCBCR_420_TP10_UBWC
            | HAL_FMT_YCBCR_P010
    )
}

#[inline]
pub const fn is_ubwcp_eligible(hal_format: i32, usage: u64, target_supports_ubwcp: bool) -> bool {
    if !target_supports_ubwcp {
        return false;
    }
    if (usage & USAGE_CPU_ACCESS_MASK) == 0 {
        return false;
    }
    if (usage & USAGE_CAMERA_OUTPUT) == 0 {
        return false;
    }
    if (usage & USAGE_GRALLOC_PRIVATE_NO_UBWC_P) != 0 {
        return false;
    }
    is_ubwcp_format(hal_format)
}

#[inline]
pub const fn is_ubwcp_stride_aligned(width: i32, stride_req: usize) -> bool {
    if width <= 0 || stride_req == 0 {
        return false;
    }
    (width as usize) % stride_req == 0
}

#[inline]
pub const fn compute_ubwcp_planar_attrs(
    hal_format: i32,
    is_yuv: bool,
    p0_offset: u32,
    p0_size: u32,
    p1_offset: u32,
    p1_size: u32,
    p3_offset: u32,
) -> Option<(u32, u32)> {
    if is_yuv {
        let next_offset = if hal_format == HAL_FMT_YCBCR_420_TP10_UBWC {
            p3_offset
        } else {
            p1_offset
        };
        let Some(p0_end) = p0_offset.checked_add(p0_size) else {
            return None;
        };
        let Some(planar_padding) = next_offset.checked_sub(p0_end) else {
            return None;
        };
        let Some(linear_size) = p0_size.checked_add(p1_size) else {
            return None;
        };
        Some((planar_padding, linear_size))
    } else {
        Some((0, p0_size))
    }
}

// ---------------------------------------------------------------------------
// extern "C" FFI Exports
// ---------------------------------------------------------------------------

#[no_mangle]
pub extern "C" fn yas_ubwc_check_alloc(
    format: u32,
    usage: u64,
    modifier: u32,
    ubwc_disabled: bool,
) -> u32 {
    check_ubwc_alloc_cached(format, usage, modifier, ubwc_disabled)
}

#[no_mangle]
pub extern "C" fn yas_ubwc_get_scheme(format: u32, usage: u64, lossy_supported: bool) -> u32 {
    ubwc_scheme(format, usage, lossy_supported)
}

#[no_mangle]
pub extern "C" fn yas_ubwc_get_batch_size(modifier: u32) -> i32 {
    ubwc_batch_size(modifier)
}

#[no_mangle]
pub extern "C" fn yas_ubwc_meta_plane_size(
    width: u64,
    height: u64,
    block_width: u32,
    block_height: u32,
    stride_align: u64,
    scanline_align: u64,
    size_align: u64,
) -> u64 {
    meta_plane_size(
        width,
        height,
        block_width,
        block_height,
        stride_align,
        scanline_align,
        size_align,
    )
}

#[no_mangle]
pub unsafe extern "C" fn yas_ubwc_get_tile_spec(
    format: u32,
    modifier: u32,
    out_spec: *mut YasUbwcTileSpec,
) -> bool {
    if out_spec.is_null() {
        return false;
    }
    match lookup_tile_spec(format, modifier) {
        Some(spec) => {
            *out_spec = spec;
            true
        }
        None => false,
    }
}

#[no_mangle]
pub unsafe extern "C" fn yas_ubwc_compute_layout(
    format: u32,
    usage: u64,
    modifier: u32,
    width: u32,
    height: u32,
    bpp: u32,
    interlaced: bool,
    lossy_supported: bool,
    include_4r: bool,
    out_result: *mut YasUbwcLayoutResult,
) -> i32 {
    if out_result.is_null() {
        return YAS_UBWC_LAYOUT_BAD_VALUE;
    }
    match compute_ubwc_layout(
        format,
        usage,
        modifier,
        width,
        height,
        bpp,
        interlaced,
        lossy_supported,
        include_4r,
    ) {
        Ok(res) => {
            *out_result = res;
            YAS_UBWC_LAYOUT_OK
        }
        Err(code) => code,
    }
}

#[no_mangle]
pub extern "C" fn yas_ubwc_align_plane_size(
    width: u64,
    height: u64,
    bpp: u32,
    stride_align: u64,
    scanline_align: u64,
    size_align: u64,
) -> u64 {
    align_plane_size(width, height, bpp, stride_align, scanline_align, size_align)
}

#[no_mangle]
pub extern "C" fn yas_ubwc_cache_invalidate() {
    for slot in &POLICY_CACHE {
        slot.store(0, Ordering::Relaxed);
    }
}

#[no_mangle]
pub extern "C" fn yas_ubwcp_map_hal_format(hal_format: i32) -> i32 {
    map_ubwcp_hal_format(hal_format)
}

#[no_mangle]
pub extern "C" fn yas_ubwcp_is_stride_aligned(width: i32, stride_req: usize) -> bool {
    is_ubwcp_stride_aligned(width, stride_req)
}

#[no_mangle]
pub extern "C" fn yas_ubwcp_is_eligible(
    hal_format: i32,
    usage: u64,
    target_supports_ubwcp: bool,
) -> bool {
    is_ubwcp_eligible(hal_format, usage, target_supports_ubwcp)
}

#[no_mangle]
pub unsafe extern "C" fn yas_ubwcp_compute_planar_attrs(
    hal_format: i32,
    is_yuv: bool,
    p0_offset: u32,
    p0_size: u32,
    p1_offset: u32,
    p1_size: u32,
    p3_offset: u32,
    out_planar_padding: *mut u32,
    out_linear_size: *mut u32,
) -> bool {
    if out_planar_padding.is_null() || out_linear_size.is_null() {
        return false;
    }
    match compute_ubwcp_planar_attrs(
        hal_format, is_yuv, p0_offset, p0_size, p1_offset, p1_size, p3_offset,
    ) {
        Some((pad, lin)) => {
            *out_planar_padding = pad;
            *out_linear_size = lin;
            true
        }
        None => false,
    }
}

// ---------------------------------------------------------------------------
// Comprehensive Host Unit Tests (`yasvara_snap_ubwc_rs_test`)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_crc32c_standard_iscsi_vector() {
        // RFC 3720 / iSCSI standard Castagnoli CRC32C check value for "123456789"
        assert_eq!(crc32c_bytes(b"123456789"), 0xE306_9283);
        // Verify u32/u64 word helpers match byte-wise Castagnoli
        let w = 0x1234_5678u32;
        assert_eq!(!crc32c_u32_scalar(!0u32, w), crc32c_bytes(&w.to_le_bytes()));
        let q = 0xDEAD_BEEF_CAFE_BABEu64;
        assert_eq!(!crc32c_u64_scalar(!0u32, q), crc32c_bytes(&q.to_le_bytes()));
    }

    #[test]
    fn test_policy_gating_and_crc32c_cache() {
        yas_ubwc_cache_invalidate();

        // Disabled flag overrides everything including explicit UBWC
        assert_eq!(
            yas_ubwc_check_alloc(FMT_RGBA_8888, USAGE_QTI_ALLOC_UBWC, MOD_EXPLICIT_UBWC, true),
            YAS_UBWC_ALLOC_DENY
        );

        // Explicit UBWC modifier ignores CPU access and R_8
        assert_eq!(
            yas_ubwc_check_alloc(FMT_R_8, USAGE_CPU_READ_MASK, MOD_EXPLICIT_UBWC, false),
            YAS_UBWC_ALLOC_ALLOW
        );

        // R_8 rejected without explicit modifier
        assert_eq!(
            yas_ubwc_check_alloc(FMT_R_8, USAGE_QTI_ALLOC_UBWC, MOD_NONE, false),
            YAS_UBWC_ALLOC_DENY
        );

        // RGBA_8888 + QTI_ALLOC_UBWC without GPU/CPU -> ALLOW (also exercises cache hit on 2nd call)
        assert_eq!(
            yas_ubwc_check_alloc(FMT_RGBA_8888, USAGE_QTI_ALLOC_UBWC, MOD_NONE, false),
            YAS_UBWC_ALLOC_ALLOW
        );
        assert_eq!(
            yas_ubwc_check_alloc(FMT_RGBA_8888, USAGE_QTI_ALLOC_UBWC, MOD_NONE, false),
            YAS_UBWC_ALLOC_ALLOW
        );

        // RGBA_FP16 + GPU_TEXTURE + QTI_ALLOC_UBWC -> NEED_GPU_CHECK
        assert_eq!(
            yas_ubwc_check_alloc(
                FMT_RGBA_FP16,
                USAGE_QTI_ALLOC_UBWC | USAGE_GPU_TEXTURE,
                MOD_NONE,
                false
            ),
            YAS_UBWC_ALLOC_NEED_GPU_CHECK
        );

        // CPU access denies UBWC even with GPU + QTI_ALLOC_UBWC
        assert_eq!(
            yas_ubwc_check_alloc(
                FMT_RGBA_8888,
                USAGE_QTI_ALLOC_UBWC | USAGE_GPU_RENDER_TARGET | 2,
                MOD_NONE,
                false
            ),
            YAS_UBWC_ALLOC_DENY
        );

        // COMPOSER_CLIENT_TARGET enables UBWC for supported formats (RGBA_1010102), not RGB_565
        assert_eq!(
            yas_ubwc_check_alloc(FMT_RGBA_1010102, USAGE_COMPOSER_CLIENT_TARGET, MOD_NONE, false),
            YAS_UBWC_ALLOC_ALLOW
        );
        assert_eq!(
            yas_ubwc_check_alloc(FMT_RGB_565, USAGE_COMPOSER_CLIENT_TARGET, MOD_NONE, false),
            YAS_UBWC_ALLOC_DENY
        );
        assert_eq!(
            yas_ubwc_check_alloc(FMT_BGR_565, USAGE_COMPOSER_CLIENT_TARGET, MOD_NONE, false),
            YAS_UBWC_ALLOC_ALLOW
        );

        // Tile-rendered depth/stencil formats enable UBWC
        assert_eq!(
            yas_ubwc_check_alloc(FMT_DEPTH_24_STENCIL_8, 0, MOD_NONE, false),
            YAS_UBWC_ALLOC_ALLOW
        );

        // ASTC always denied
        assert_eq!(
            yas_ubwc_check_alloc(0x93B0, USAGE_QTI_ALLOC_UBWC, MOD_NONE, false),
            YAS_UBWC_ALLOC_DENY
        );
        assert_eq!(
            yas_ubwc_check_alloc(0x93DD, USAGE_QTI_ALLOC_UBWC, MOD_NONE, false),
            YAS_UBWC_ALLOC_DENY
        );

        // High modifier (>= 64) bypasses cache cleanly
        assert_eq!(
            yas_ubwc_check_alloc(FMT_RGBA_8888, USAGE_QTI_ALLOC_UBWC, 100, false),
            YAS_UBWC_ALLOC_ALLOW
        );
    }

    #[test]
    fn test_ubwc_scheme_and_batch_size() {
        assert_eq!(
            yas_ubwc_get_scheme(FMT_RGBA_8888, USAGE_QTI_ALLOC_UBWC_L_8_TO_5, true),
            COMP_QTI_UBWC_LOSSY_8_TO_5
        );
        assert_eq!(
            yas_ubwc_get_scheme(FMT_RGBA_8888, USAGE_QTI_ALLOC_UBWC_L_2_TO_1, true),
            COMP_QTI_UBWC_LOSSY_2_TO_1
        );
        // Lossy disabled -> falls through to QTI_ALLOC_UBWC / NONE
        assert_eq!(
            yas_ubwc_get_scheme(
                FMT_RGBA_8888,
                USAGE_QTI_ALLOC_UBWC_L_8_TO_5 | USAGE_QTI_ALLOC_UBWC,
                false
            ),
            COMP_QTI_UBWC
        );
        assert_eq!(
            yas_ubwc_get_scheme(FMT_YCBCR_420_SP, USAGE_QTI_PRIVATE_ALLOC_UBWC_PI, true),
            COMP_QTI_UBWC
        );
        assert_eq!(yas_ubwc_get_scheme(FMT_RGBA_8888, 0, true), COMP_NONE);

        assert_eq!(yas_ubwc_get_batch_size(MOD_NONE), 1);
        assert_eq!(yas_ubwc_get_batch_size(MOD_UBWC_FLEX_2_BATCH), 2);
        assert_eq!(yas_ubwc_get_batch_size(MOD_UBWC_FLEX_4_BATCH), 4);
        assert_eq!(yas_ubwc_get_batch_size(MOD_UBWC_FLEX_8_BATCH), 8);
        assert_eq!(yas_ubwc_get_batch_size(MOD_UBWC_FLEX), 16);
    }

    #[test]
    fn test_rgb_formats_poco_f7_native_and_framefx() {
        // POCO F7 (onyx) native panel: 1280 x 2772
        let r = compute_ubwc_layout(
            FMT_RGBA_8888,
            USAGE_QTI_ALLOC_UBWC,
            MOD_NONE,
            1280,
            2772,
            4,
            false,
            true,
            true,
        )
        .unwrap();
        assert_eq!(r.mmm_color_format, MMM_COLOR_FMT_RGBA8888_UBWC);
        assert_eq!(r.base_plane_count, 1);
        // stride = align(1280*4, 256) = 5120
        assert_eq!(r.planes[0].data_stride_bytes, 5120);
        // scanlines = align(2772, 16) = 2784
        assert_eq!(r.planes[0].data_scanlines, 2784);
        // meta_stride = align(ceil(1280/16)=80, 64) = 128
        assert_eq!(r.planes[0].meta_stride_bytes, 128);
        // meta_scanlines = align(ceil(2772/4)=693, 16) = 704
        assert_eq!(r.planes[0].meta_scanlines, 704);
        // meta_size = align(128 * 704 = 90112, 4096) = 90112
        assert_eq!(r.planes[0].meta_size_bytes, 90112);
        // data_size = align(5120 * 2784 = 14254080, 4096) = 14254080
        assert_eq!(r.planes[0].data_size_bytes, 14_254_080);
        assert_eq!(r.planes[0].meta_offset_bytes, 0);
        assert_eq!(r.planes[0].data_offset_bytes, 90112);
        assert_eq!(r.alloc_size_bytes, 90112 + 14_254_080);

        // FrameFX RGBA_FP16 (8 bpp, tile 8x4) at 1280x2772
        let fp16 = compute_ubwc_layout(
            FMT_RGBA_FP16,
            USAGE_QTI_ALLOC_UBWC,
            MOD_NONE,
            1280,
            2772,
            8,
            false,
            true,
            true,
        )
        .unwrap();
        assert_eq!(fp16.mmm_color_format, MMM_COLOR_FMT_RGBA16161616F_UBWC);
        assert_eq!(fp16.planes[0].data_stride_bytes, 10240); // align(1280*8, 256)
        assert_eq!(fp16.planes[0].meta_stride_bytes, 192); // align(ceil(1280/8)=160, 64)
        assert_eq!(fp16.planes[0].meta_scanlines, 704);

        // FrameFX RGBA_1010102 at 1920x1080
        let hdr = compute_ubwc_layout(
            FMT_RGBA_1010102,
            USAGE_QTI_ALLOC_UBWC,
            MOD_NONE,
            1920,
            1080,
            4,
            false,
            true,
            true,
        )
        .unwrap();
        assert_eq!(hdr.mmm_color_format, MMM_COLOR_FMT_RGBA1010102_UBWC);
        assert_eq!(hdr.planes[0].data_stride_bytes, 7680);
        assert_eq!(hdr.planes[0].data_scanlines, 1088);
        assert_eq!(hdr.planes[0].meta_stride_bytes, 128);
        assert_eq!(hdr.planes[0].meta_scanlines, 272);

        // Lossy 2:1 halves data scanlines input
        let lossy21 = compute_ubwc_layout(
            FMT_RGBA_8888,
            USAGE_QTI_ALLOC_UBWC_L_2_TO_1,
            MOD_NONE,
            1920,
            1080,
            4,
            false,
            true,
            true,
        )
        .unwrap();
        assert_eq!(lossy21.mmm_color_format, MMM_COLOR_FMT_RGBA8888_L_2_1_UBWC);
        assert_eq!(lossy21.planes[0].data_scanlines, 544); // align(540, 16)
        assert_eq!(lossy21.planes[0].meta_scanlines, 272); // align(ceil(1080/4), 16)

        // Lossy + COMPOSER_CLIENT_TARGET rejected
        assert_eq!(
            compute_ubwc_layout(
                FMT_RGBA_8888,
                USAGE_COMPOSER_CLIENT_TARGET | USAGE_QTI_ALLOC_UBWC_L_8_TO_5,
                MOD_NONE,
                1920,
                1080,
                4,
                false,
                true,
                true
            ),
            Err(YAS_UBWC_LAYOUT_UNSUPPORTED)
        );
    }

    #[test]
    fn test_yuv_formats_nv12_4r_p010_tp10_and_flex() {
        // NV12 UBWC at 3840x2160 (4K video/camera — above interlace threshold)
        let nv12_4k = compute_ubwc_layout(
            FMT_YCBCR_420_SP,
            USAGE_QTI_ALLOC_UBWC,
            MOD_NONE,
            3840,
            2160,
            1,
            false,
            true,
            true,
        )
        .unwrap();
        assert_eq!(nv12_4k.mmm_color_format, MMM_COLOR_FMT_NV12_UBWC);
        assert_eq!(nv12_4k.base_plane_count, 2);
        assert_eq!(nv12_4k.planes[0].data_stride_bytes, 3840); // align(3840, 128)
        assert_eq!(nv12_4k.planes[0].data_scanlines, 2176); // align(2160, 32)
        assert_eq!(nv12_4k.planes[0].meta_stride_bytes, 128); // align(3840/32=120, 64)
        assert_eq!(nv12_4k.planes[0].meta_scanlines, 272); // align(2160/8=270, 16)
        assert_eq!(nv12_4k.planes[1].data_stride_bytes, 3840);
        assert_eq!(nv12_4k.planes[1].data_scanlines, 1088); // align(1080, 32)
        assert_eq!(nv12_4k.planes[1].meta_stride_bytes, 128); // align(1920/16=120, 64)
        assert_eq!(nv12_4k.planes[1].meta_scanlines, 144); // align(1080/8=135, 16)
        assert_eq!(nv12_4k.alloc_size_bytes, nv12_4k.layout_size_bytes);

        // NV12 UBWC at 1920x1080 (<= interlace threshold: alloc_size uses doubled half-height fields)
        let nv12_1080 = compute_ubwc_layout(
            FMT_YCBCR_420_SP,
            USAGE_QTI_ALLOC_UBWC,
            MOD_NONE,
            1920,
            1080,
            1,
            false,
            true,
            true,
        )
        .unwrap();
        assert!(nv12_1080.alloc_size_bytes >= nv12_1080.layout_size_bytes);

        // NV12 4R UBWC
        let nv12_4r = compute_ubwc_layout(
            FMT_YCBCR_420_SP,
            USAGE_QTI_ALLOC_UBWC,
            MOD_4R,
            3840,
            2160,
            1,
            false,
            true,
            true,
        )
        .unwrap();
        assert_eq!(nv12_4r.mmm_color_format, MMM_COLOR_FMT_NV124R_UBWC);
        assert_eq!(nv12_4r.planes[0].data_stride_bytes, 3840); // align(3840, 256)
        assert_eq!(nv12_4r.planes[0].data_scanlines, 2160); // align(2160, 16)
        assert_eq!(nv12_4r.planes[0].meta_stride_bytes, 64); // align(3840/64=60, 64)
        assert_eq!(nv12_4r.planes[0].meta_scanlines, 544); // align(2160/4=540, 16)

        // P010 UBWC at 3840x2160
        let p010 = compute_ubwc_layout(
            FMT_YCBCR_P010,
            USAGE_QTI_ALLOC_UBWC,
            MOD_NONE,
            3840,
            2160,
            2,
            false,
            true,
            true,
        )
        .unwrap();
        assert_eq!(p010.mmm_color_format, MMM_COLOR_FMT_P010_UBWC);
        assert_eq!(p010.planes[0].data_stride_bytes, 7680); // align(3840*2, 256)
        assert_eq!(p010.planes[0].data_scanlines, 2160); // align(2160, 16)
        assert_eq!(p010.planes[0].meta_stride_bytes, 128); // align(3840/32=120, 64)
        assert_eq!(p010.planes[0].meta_scanlines, 544); // align(2160/4=540, 16)

        // TP10 UBWC at 1920x1080
        let tp10 = compute_ubwc_layout(
            FMT_TP10,
            USAGE_QTI_ALLOC_UBWC,
            MOD_NONE,
            1920,
            1080,
            2,
            false,
            true,
            true,
        )
        .unwrap();
        assert_eq!(tp10.mmm_color_format, MMM_COLOR_FMT_NV12_BPP10_UBWC);
        // align(1920, 192) = 1920 -> *4/3 = 2560 -> align(2560, 256) = 2560
        assert_eq!(tp10.planes[0].data_stride_bytes, 2560);
        assert_eq!(tp10.planes[0].data_scanlines, 1088); // align(1080, 16)
        assert_eq!(tp10.planes[0].meta_stride_bytes, 64); // align(1920/48=40, 64)
        assert_eq!(tp10.planes[0].meta_scanlines, 272); // align(1080/4=270, 16)

        // FLEX 4-batch multiplies alloc_size_bytes by 4
        let flex4 = compute_ubwc_layout(
            FMT_YCBCR_420_SP,
            USAGE_QTI_ALLOC_UBWC,
            MOD_UBWC_FLEX_4_BATCH,
            3840,
            2160,
            1,
            false,
            true,
            true,
        )
        .unwrap();
        assert_eq!(flex4.batch_size, 4);
        assert_eq!(flex4.alloc_size_bytes, nv12_4k.alloc_size_bytes * 4);
        assert_eq!(flex4.layout_size_bytes, flex4.alloc_size_bytes);
    }

    #[test]
    fn test_overflow_and_edge_cases() {
        // Zero width / height
        assert_eq!(
            compute_ubwc_layout(FMT_RGBA_8888, USAGE_QTI_ALLOC_UBWC, MOD_NONE, 0, 1080, 4, false, true, true),
            Err(YAS_UBWC_LAYOUT_BAD_VALUE)
        );
        assert_eq!(
            compute_ubwc_layout(FMT_RGBA_8888, USAGE_QTI_ALLOC_UBWC, MOD_NONE, 1920, 0, 4, false, true, true),
            Err(YAS_UBWC_LAYOUT_BAD_VALUE)
        );

        // Huge dimensions -> clean overflow error, zero panic/wrap
        assert_eq!(
            compute_ubwc_layout(
                FMT_RGBA_8888,
                USAGE_QTI_ALLOC_UBWC,
                MOD_NONE,
                u32::MAX,
                u32::MAX,
                4,
                false,
                true,
                true
            ),
            Err(YAS_UBWC_LAYOUT_OVERFLOW)
        );
        assert_eq!(
            compute_ubwc_layout(
                FMT_RGBA_FP16,
                USAGE_QTI_ALLOC_UBWC,
                MOD_NONE,
                65536,
                65536,
                8,
                false,
                true,
                true
            ),
            Err(YAS_UBWC_LAYOUT_OVERFLOW)
        );

        // Meta plane size zero & overflow guards
        assert_eq!(yas_ubwc_meta_plane_size(1920, 1080, 0, 4, 64, 16, 4096), 0);
        assert_eq!(yas_ubwc_meta_plane_size(1920, 1080, 16, 0, 64, 16, 4096), 0);
        assert_eq!(yas_ubwc_meta_plane_size(1920, 1080, 16, 4, 0, 16, 4096), 0);
        assert_eq!(yas_ubwc_meta_plane_size(u64::MAX, u64::MAX, 16, 4, 64, 16, 4096), 0);
        // Valid RGBA8888 1920x1080 meta plane: align(ceil(1920/16)=120,64)=128, align(ceil(1080/4)=270,16)=272 -> 34816 -> 4K align = 36864
        assert_eq!(yas_ubwc_meta_plane_size(1920, 1080, 16, 4, 64, 16, 4096), 36864);

        // Unknown format returns GPU fallback status
        assert_eq!(
            compute_ubwc_layout(FMT_DEPTH_24, USAGE_QTI_ALLOC_UBWC, MOD_NONE, 1080, 1920, 4, false, true, true),
            Err(YAS_UBWC_LAYOUT_FALLBACK_GPU)
        );
    }

    #[test]
    fn test_tile_spec_lookup() {
        let mut spec = YasUbwcTileSpec::default();
        assert!(unsafe { yas_ubwc_get_tile_spec(FMT_RGBA_FP16, MOD_NONE, &mut spec) });
        assert_eq!(spec.tile_width, 8);
        assert_eq!(spec.tile_height, 4);
        assert_eq!(spec.bpp, 8);

        assert!(unsafe { yas_ubwc_get_tile_spec(FMT_YCBCR_420_SP, MOD_4R, &mut spec) });
        assert_eq!(spec.tile_width, 64);
        assert_eq!(spec.uv_tile_width, 32);

        assert!(unsafe { yas_ubwc_get_tile_spec(FMT_TP10, MOD_NONE, &mut spec) });
        assert_eq!(spec.tile_width, 48);
        assert_eq!(spec.uv_tile_width, 24);

        assert!(!unsafe { yas_ubwc_get_tile_spec(FMT_R_8, MOD_NONE, &mut spec) });
    }

    #[test]
    fn test_gralloc_ubwcp_utils() {
        assert_eq!(yas_ubwcp_map_hal_format(HAL_FMT_RGBA_8888), YAS_UBWCP_FMT_RGBA8888);
        assert_eq!(yas_ubwcp_map_hal_format(HAL_FMT_NV12_ENCODEABLE), YAS_UBWCP_FMT_NV12);
        assert_eq!(yas_ubwcp_map_hal_format(HAL_FMT_YCBCR_420_TP10_UBWC), YAS_UBWCP_FMT_TP10);
        assert_eq!(yas_ubwcp_map_hal_format(HAL_FMT_YCBCR_420_P010_UBWC), YAS_UBWCP_FMT_P010);
        assert_eq!(yas_ubwcp_map_hal_format(0x9999), YAS_UBWCP_FMT_NUM_FORMATS);

        assert!(yas_ubwcp_is_stride_aligned(1280, 64));
        assert!(!yas_ubwcp_is_stride_aligned(1281, 64));
        assert!(!yas_ubwcp_is_stride_aligned(0, 64));
        assert!(!yas_ubwcp_is_stride_aligned(1280, 0));

        // UBWCP eligibility
        let cam_cpu = USAGE_CAMERA_OUTPUT | 2;
        assert!(yas_ubwcp_is_eligible(HAL_FMT_NV12_ENCODEABLE, cam_cpu, true));
        assert!(!yas_ubwcp_is_eligible(HAL_FMT_NV12_ENCODEABLE, cam_cpu, false));
        assert!(!yas_ubwcp_is_eligible(
            HAL_FMT_NV12_ENCODEABLE,
            cam_cpu | USAGE_GRALLOC_PRIVATE_NO_UBWC_P,
            true
        ));
        assert!(!yas_ubwcp_is_eligible(HAL_FMT_NV12_ENCODEABLE, USAGE_CAMERA_OUTPUT, true));

        // Planar attributes: TP10 uses p3_offset, NV12 uses p1_offset, RGB returns 0 padding
        let mut pad = 0u32;
        let mut lin = 0u32;
        assert!(unsafe {
            yas_ubwcp_compute_planar_attrs(
                HAL_FMT_YCBCR_420_TP10_UBWC,
                true,
                4096,
                100_000,
                108_000,
                50_000,
                112_096,
                &mut pad,
                &mut lin,
            )
        });
        assert_eq!(pad, 8000);
        assert_eq!(lin, 150_000);

        assert!(unsafe {
            yas_ubwcp_compute_planar_attrs(
                HAL_FMT_NV12_ENCODEABLE,
                true,
                0,
                65536,
                69632,
                32768,
                0,
                &mut pad,
                &mut lin,
            )
        });
        assert_eq!(pad, 4096);
        assert_eq!(lin, 98304);

        assert!(unsafe {
            yas_ubwcp_compute_planar_attrs(
                HAL_FMT_RGBA_8888,
                false,
                0,
                14_000_000,
                0,
                0,
                0,
                &mut pad,
                &mut lin,
            )
        });
        assert_eq!(pad, 0);
        assert_eq!(lin, 14_000_000);

        // Underflow rejected safely
        assert!(!unsafe {
            yas_ubwcp_compute_planar_attrs(
                HAL_FMT_NV12_ENCODEABLE,
                true,
                4096,
                100_000,
                50_000,
                50_000,
                0,
                &mut pad,
                &mut lin,
            )
        });
    }
}
