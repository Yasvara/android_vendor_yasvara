// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! `#![no_std]` zero-alloc Rust hotpath library for Gralloc BufferManager, Utils,
//! SnapHelper, and Allocator AIDL on SM8735 / Snapdragon 8s Gen 4 (ARMv9.2-A).
//!
//! Strictly 0 SVE/SVE2, 0 runtime `getauxval`, 0 heap allocations.

#![cfg_attr(feature = "standalone", no_std)]
#![allow(clippy::missing_safety_doc)]

#[cfg(all(not(test), feature = "standalone"))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    #[cfg(target_arch = "aarch64")]
    // SAFETY: Intentional unrecoverable hardware trap on panic in no_std FFI staticlib.
    unsafe {
        core::arch::asm!("brk #1", options(noreturn, nomem, nostack));
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        extern "C" {
            fn abort() -> !;
        }
        // SAFETY: Standard C abort() terminates without unwinding.
        unsafe {
            abort();
        }
    }
}

// =============================================================================
// Error Codes (matching `yasvara_gralloc_buf_rs.h`)
// =============================================================================
pub const YAS_GRALLOC_OK: i32 = 0;
pub const YAS_GRALLOC_ERR_UNSUPPORTED: i32 = -1;
pub const YAS_GRALLOC_ERR_BAD_VALUE: i32 = -2;
pub const YAS_GRALLOC_ERR_BAD_DESCRIPTOR: i32 = -3;

// =============================================================================
// Android / QTI HAL PixelFormat Constants (from PixelFormat.aidl & QtiGrallocDefs.h)
// =============================================================================
const HAL_RGBA_8888: i32 = 0x1;
const HAL_RGBX_8888: i32 = 0x2;
const HAL_RGB_888: i32 = 0x3;
const HAL_RGB_565: i32 = 0x4;
const HAL_BGRA_8888: i32 = 0x5;
const HAL_RGBA_5551: i32 = 0x6;
const HAL_RGBA_4444: i32 = 0x7;
const HAL_YCBCR_422_SP: i32 = 0x10;
const HAL_YCRCB_420_SP: i32 = 0x11;
const HAL_YCBCR_422_I: i32 = 0x14;
const HAL_RGBA_FP16: i32 = 0x16;
const HAL_RAW16: i32 = 0x20;
const HAL_BLOB: i32 = 0x21;
const HAL_IMPLEMENTATION_DEFINED: i32 = 0x22;
const HAL_YCBCR_420_888: i32 = 0x23;
const HAL_RAW_OPAQUE: i32 = 0x24;
const HAL_RAW10: i32 = 0x25;
const HAL_RAW12: i32 = 0x26;
const HAL_RGBA_1010102: i32 = 0x2B;
const HAL_DEPTH_16: i32 = 0x30;
const HAL_DEPTH_24: i32 = 0x31;
const HAL_DEPTH_24_STENCIL_8: i32 = 0x32;
const HAL_DEPTH_32F: i32 = 0x33;
const HAL_DEPTH_32F_STENCIL_8: i32 = 0x34;
const HAL_STENCIL_8: i32 = 0x35;
const HAL_YCBCR_P010: i32 = 0x36;
const HAL_AIDL_R_8: i32 = 0x38;
const HAL_R_16_UINT: i32 = 0x39;
const HAL_RG_1616_UINT: i32 = 0x3A;
const HAL_RGBA_10101010: i32 = 0x3B;

const HAL_NV12_ENCODEABLE: i32 = 0x102;
const HAL_YCBCR_420_SP: i32 = 0x109;
const HAL_YCRCB_422_SP: i32 = 0x10B;
const HAL_QTI_R_8: i32 = 0x10D;
const HAL_RG_88: i32 = 0x10E;
const HAL_YCRCB_422_I: i32 = 0x111;
const HAL_BGRX_8888: i32 = 0x112;
const HAL_NV21_ZSL: i32 = 0x113;
const HAL_YCRCB_420_SP_VENUS: i32 = 0x114;
const HAL_BGR_565: i32 = 0x115;
const HAL_NV12_HEIF: i32 = 0x116;
const HAL_ARGB_2101010: i32 = 0x117;
const HAL_RGBX_1010102: i32 = 0x118;
const HAL_XRGB_2101010: i32 = 0x119;
const HAL_BGRA_1010102: i32 = 0x11A;
const HAL_ABGR_2101010: i32 = 0x11B;
const HAL_BGRX_1010102: i32 = 0x11C;
const HAL_XBGR_2101010: i32 = 0x11D;
const HAL_CBYCRY_422_I: i32 = 0x120;
const HAL_BGR_888: i32 = 0x121;
const HAL_RAW8: i32 = 0x123;
const HAL_YCBCR_420_P010_UBWC: i32 = 0x124;
const HAL_NV12_LINEAR_FLEX: i32 = 0x125;
const HAL_NV12_UBWC_FLEX: i32 = 0x126;
const HAL_MULTIPLANAR_FLEX: i32 = 0x127;
const HAL_NV12_UBWC_FLEX_2_BATCH: i32 = 0x128;
const HAL_NV12_UBWC_FLEX_4_BATCH: i32 = 0x129;
const HAL_NV12_UBWC_FLEX_8_BATCH: i32 = 0x130;
const HAL_NV12_FLEX_2_BATCH: i32 = 0x140;
const HAL_NV12_FLEX_4_BATCH: i32 = 0x141;
const HAL_NV12_FLEX_8_BATCH: i32 = 0x142;
const HAL_RAW14: i32 = 0x144;

const HAL_ASTC_RGBA_FIRST: i32 = 0x93B0;
const HAL_ASTC_RGBA_LAST: i32 = 0x93BD;
const HAL_ASTC_SRGB_FIRST: i32 = 0x93D0;
const HAL_ASTC_SRGB_LAST: i32 = 0x93DD;

const HAL_Y8: i32 = 0x2020_3859;
const HAL_Y16: i32 = 0x2036_3159;
const HAL_YV12: i32 = 0x3231_5659;

const HAL_NV21_ENCODEABLE: i32 = 0x7FA3_0C00;
const HAL_YCRCB_420_SP_ADRENO: i32 = 0x7FA3_0C01;
const HAL_YCBCR_420_SP_TILED: i32 = 0x7FA3_0C03;
const HAL_YCBCR_420_SP_VENUS: i32 = 0x7FA3_0C04;
const HAL_YCBCR_420_SP_VENUS_UBWC: i32 = 0x7FA3_0C06;
const HAL_YCBCR_420_SP_4R_UBWC: i32 = 0x7FA3_0C07;
const HAL_YCBCR_420_TP10_UBWC: i32 = 0x7FA3_0C09;
const HAL_YCBCR_420_P010_VENUS: i32 = 0x7FA3_0C0A;

// =============================================================================
// SnapAlloc PixelFormatModifier Constants (from PixelFormatModifier.h)
// =============================================================================
const MOD_NONE: u32 = 0;
const MOD_VENUS: u32 = 1;
const MOD_ADRENO: u32 = 2;
const MOD_FLEX: u32 = 3;
const MOD_LINEAR_FLEX: u32 = 4;
const MOD_UBWC_FLEX: u32 = 5;
const MOD_UBWC_FLEX_2_BATCH: u32 = 6;
const MOD_UBWC_FLEX_4_BATCH: u32 = 7;
const MOD_UBWC_FLEX_8_BATCH: u32 = 8;
const MOD_TILED: u32 = 9;
const MOD_ENCODEABLE: u32 = 10;
const MOD_HEIF: u32 = 11;
const MOD_4R: u32 = 12;
const MOD_EXPLICIT_UBWC: u32 = 13;

// =============================================================================
// BufferUsage Bitmasks (from BufferUsage.aidl, QtiGrallocDefs.h, BufferUsage.h)
// =============================================================================
const USAGE_CPU_READ_MASK: u64 = 0xF;
const USAGE_CPU_READ_RARELY: u64 = 2;
const USAGE_CPU_READ_OFTEN: u64 = 3;
const USAGE_CPU_WRITE_MASK: u64 = 0xF << 4;
const USAGE_CPU_WRITE_RARELY: u64 = 2 << 4;
const USAGE_CPU_WRITE_OFTEN: u64 = 3 << 4;

const USAGE_GPU_TEXTURE: u64 = 1 << 8;
const USAGE_GPU_RENDER_TARGET: u64 = 1 << 9;
const USAGE_COMPOSER_OVERLAY: u64 = 1 << 11;
const USAGE_COMPOSER_CLIENT_TARGET: u64 = 1 << 12;
const USAGE_PROTECTED: u64 = 1 << 14;
const USAGE_COMPOSER_CURSOR: u64 = 1 << 15;
const USAGE_VIDEO_ENCODER: u64 = 1 << 16;
const USAGE_CAMERA_OUTPUT: u64 = 1 << 17;
const USAGE_CAMERA_INPUT: u64 = 1 << 18;
const USAGE_RENDERSCRIPT: u64 = 1 << 20;
const USAGE_VIDEO_DECODER: u64 = 1 << 22;
const USAGE_SENSOR_DIRECT_DATA: u64 = 1 << 23;
const USAGE_GPU_DATA_BUFFER: u64 = 1 << 24;
const USAGE_GPU_CUBE_MAP: u64 = 1 << 25;
const USAGE_GPU_MIPMAP_COMPLETE: u64 = 1 << 26;
const USAGE_HW_IMAGE_ENCODER: u64 = 1 << 27;

const USAGE_QTI_ALLOC_UBWC: u64 = 1 << 28;
const USAGE_QTI_UNCACHED: u64 = 1 << 29;
const USAGE_QTI_10BIT: u64 = 1 << 30;
const USAGE_QTI_SECURE_DISPLAY: u64 = 1 << 31;
const USAGE_FRONT_BUFFER: u64 = 1 << 32;

const USAGE_QTI_VIDEO_NV21_ENCODER: u64 = 1 << 48;
const USAGE_QTI_ALLOC_UBWC_PI: u64 = 1 << 49;
const USAGE_QTI_CDSP: u64 = 1 << 50;
const USAGE_QTI_WFD: u64 = 1 << 51;
const USAGE_QTI_VIDEO_HW: u64 = 1 << 52;
const USAGE_QTI_TRUSTED_VM: u64 = 1 << 53;
const USAGE_QTI_ALLOC_UBWC_4R: u64 = 1 << 55;
const USAGE_QTI_ALLOC_UBWC_L_2_TO_1: u64 = 1 << 57;
const USAGE_QTI_MULTI_VIEW_INFO: u64 = 1 << 58;
const USAGE_QTI_ALLOC_UBWC_L_8_TO_5: u64 = 1 << 59;

/// All non-CPU usage bits that map 1:1 between Gralloc and SnapAlloc.
const KNOWN_NON_CPU_USAGE_MASK: u64 = USAGE_GPU_TEXTURE
    | USAGE_GPU_RENDER_TARGET
    | USAGE_COMPOSER_OVERLAY
    | USAGE_COMPOSER_CLIENT_TARGET
    | USAGE_PROTECTED
    | USAGE_COMPOSER_CURSOR
    | USAGE_VIDEO_ENCODER
    | USAGE_CAMERA_OUTPUT
    | USAGE_CAMERA_INPUT
    | USAGE_RENDERSCRIPT
    | USAGE_VIDEO_DECODER
    | USAGE_SENSOR_DIRECT_DATA
    | USAGE_GPU_DATA_BUFFER
    | USAGE_GPU_CUBE_MAP
    | USAGE_GPU_MIPMAP_COMPLETE
    | USAGE_HW_IMAGE_ENCODER
    | USAGE_QTI_ALLOC_UBWC
    | USAGE_QTI_UNCACHED
    | USAGE_QTI_10BIT
    | USAGE_QTI_SECURE_DISPLAY
    | USAGE_FRONT_BUFFER
    | USAGE_QTI_VIDEO_NV21_ENCODER
    | USAGE_QTI_ALLOC_UBWC_PI
    | USAGE_QTI_CDSP
    | USAGE_QTI_WFD
    | USAGE_QTI_VIDEO_HW
    | USAGE_QTI_TRUSTED_VM
    | USAGE_QTI_ALLOC_UBWC_4R
    | USAGE_QTI_ALLOC_UBWC_L_2_TO_1
    | USAGE_QTI_MULTI_VIEW_INFO
    | USAGE_QTI_ALLOC_UBWC_L_8_TO_5;

/// Bits 33..=47 must be zero (`ValidateGrallocUsage`).
const FUTURE_USAGE_RESERVED_MASK: u64 = 0x0000_FFFE_0000_0000;

const ONLY_GPU_USAGE_MASK: u64 = USAGE_GPU_TEXTURE
    | USAGE_GPU_RENDER_TARGET
    | USAGE_GPU_CUBE_MAP
    | USAGE_GPU_MIPMAP_COMPLETE
    | USAGE_GPU_DATA_BUFFER
    | USAGE_RENDERSCRIPT;

const NON_GPU_USAGE_MASK: u64 = USAGE_COMPOSER_CLIENT_TARGET
    | USAGE_COMPOSER_OVERLAY
    | USAGE_COMPOSER_CURSOR
    | USAGE_VIDEO_ENCODER
    | USAGE_CAMERA_OUTPUT
    | USAGE_CAMERA_INPUT
    | USAGE_VIDEO_DECODER
    | USAGE_QTI_CDSP
    | USAGE_CPU_READ_MASK
    | USAGE_CPU_WRITE_MASK
    | USAGE_QTI_SECURE_DISPLAY
    | USAGE_QTI_VIDEO_HW;

// =============================================================================
// Dataspace / ColorMetaData Constants (Dataspace.aidl & QtiColor*.h)
// =============================================================================
const DS_STANDARD_MASK: u32 = 63 << 16;
const DS_STANDARD_BT709: u32 = 1 << 16;
const DS_STANDARD_BT601_625: u32 = 2 << 16;
const DS_STANDARD_BT601_525: u32 = 4 << 16;
const DS_STANDARD_BT2020: u32 = 6 << 16;
const DS_STANDARD_BT470M: u32 = 8 << 16;
const DS_STANDARD_FILM: u32 = 9 << 16;
const DS_STANDARD_DCI_P3: u32 = 10 << 16;
const DS_STANDARD_ADOBE_RGB: u32 = 11 << 16;

const DS_TRANSFER_MASK: u32 = 31 << 22;
const DS_TRANSFER_LINEAR: u32 = 1 << 22;
const DS_TRANSFER_SRGB: u32 = 2 << 22;
const DS_TRANSFER_SMPTE_170M: u32 = 3 << 22;
const DS_TRANSFER_GAMMA2_2: u32 = 4 << 22;
const DS_TRANSFER_GAMMA2_8: u32 = 6 << 22;
const DS_TRANSFER_ST2084: u32 = 7 << 22;
const DS_TRANSFER_HLG: u32 = 8 << 22;

const DS_RANGE_MASK: u32 = 7 << 27;
const DS_RANGE_FULL: u32 = 1 << 27;
const DS_RANGE_LIMITED: u32 = 2 << 27;
const DS_RANGE_EXTENDED: u32 = 3 << 27;

const QTI_PRIMARIES_BT709_5: i32 = 1;
const QTI_PRIMARIES_BT470_6M: i32 = 4;
const QTI_PRIMARIES_BT601_6_625: i32 = 5;
const QTI_PRIMARIES_BT601_6_525: i32 = 6;
const QTI_PRIMARIES_GENERIC_FILM: i32 = 8;
const QTI_PRIMARIES_BT2020: i32 = 9;
const QTI_PRIMARIES_ADOBE_RGB: i32 = 11;
const QTI_PRIMARIES_DCIP3: i32 = 12;

const QTI_TRANSFER_SRGB: i32 = 1;
const QTI_TRANSFER_GAMMA2_2: i32 = 4;
const QTI_TRANSFER_GAMMA2_8: i32 = 5;
const QTI_TRANSFER_SMPTE_170M: i32 = 6;
const QTI_TRANSFER_LINEAR: i32 = 8;
const QTI_TRANSFER_SMPTE_ST2084: i32 = 16;
const QTI_TRANSFER_HLG: i32 = 18;

const QTI_RANGE_LIMITED: i32 = 0;
const QTI_RANGE_FULL: i32 = 1;
const QTI_RANGE_EXTENDED: i32 = 2;

const HAL_CSC_ITU_R_601: u32 = 0;
const HAL_CSC_ITU_R_601_FR: u32 = 1;
const HAL_CSC_ITU_R_709: u32 = 2;
const HAL_CSC_ITU_R_2020: u32 = 3;
const HAL_CSC_ITU_R_2020_FR: u32 = 4;
const HAL_CSC_ITU_R_709_FR: u32 = 5;

// =============================================================================
// FFI Structs
// =============================================================================
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct YasSnapPlaneIn {
    pub offset_in_bytes: i32,
    pub sample_increment_bits: i32,
    pub horizontal_stride_in_bytes: i32,
    pub scanlines: i32,
    pub size_in_bytes: i32,
    pub horizontal_subsampling: i32,
    pub vertical_subsampling: i32,
    pub component_count: i32,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct YasGrallocPlaneOut {
    pub offset_in_bytes: i64,
    pub sample_increment_in_bits: i64,
    pub stride_in_bytes: i64,
    pub total_size_in_bytes: i64,
    pub horizontal_subsampling: i64,
    pub vertical_subsampling: i64,
    pub width_in_samples: i64,
    pub height_in_samples: i64,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct YasFormatLayoutPlaneOut {
    pub h_subsampling: u32,
    pub v_subsampling: u32,
    pub offset: u32,
    pub step: i32,
    pub stride: i32,
    pub stride_bytes: i32,
    pub scanlines: i32,
    pub size: u32,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct YasAllocDescriptor {
    pub width: u32,
    pub height: u32,
    pub layer_count: u32,
    pub format: i32,
    pub usage: u64,
    pub reserved_size: u64,
    pub additional_options_count: u32,
    pub count: i32,
}

// =============================================================================
// 1. HW CRC32C Hashing (ARMv8/ARMv9 `crc32cw`/`crc32cx` + Castagnoli Scalar)
// =============================================================================

/// Reflected Castagnoli polynomial for CRC32C (matches ARMv8 `crc32c*`).
#[allow(dead_code)]
const CRC32C_POLY: u32 = 0x82F6_3B78;

#[inline(always)]
#[allow(dead_code)]
const fn crc32c_u32_scalar(mut crc: u32, val: u32) -> u32 {
    crc ^= val;
    let mut i = 0;
    while i < 32 {
        let mask = (crc & 1).wrapping_neg();
        crc = (crc >> 1) ^ (CRC32C_POLY & mask);
        i += 1;
    }
    crc
}

#[inline(always)]
#[allow(dead_code)]
const fn crc32c_u64_scalar(crc: u32, val: u64) -> u32 {
    let lo = crc32c_u32_scalar(crc, val as u32);
    crc32c_u32_scalar(lo, (val >> 32) as u32)
}

#[inline(always)]
pub fn crc32c_u32_hw(seed: u32, val: u32) -> u32 {
    #[cfg(all(target_arch = "aarch64", target_feature = "crc"))]
    {
        let mut out = seed;
        // SAFETY: `target_feature = "crc"` is enabled at compile time on ARMv9.2-A.
        unsafe {
            core::arch::asm!(
                "crc32cw {crc:w}, {crc:w}, {val:w}",
                crc = inout(reg) out,
                val = in(reg) val,
                options(pure, nomem, nostack)
            );
        }
        out
    }
    #[cfg(not(all(target_arch = "aarch64", target_feature = "crc")))]
    {
        crc32c_u32_scalar(seed, val)
    }
}

#[inline(always)]
pub fn crc32c_u64_hw(seed: u32, val: u64) -> u32 {
    #[cfg(all(target_arch = "aarch64", target_feature = "crc"))]
    {
        let mut out = seed;
        // SAFETY: `target_feature = "crc"` is enabled at compile time on ARMv9.2-A.
        unsafe {
            core::arch::asm!(
                "crc32cx {crc:w}, {crc:w}, {val:x}",
                crc = inout(reg) out,
                val = in(reg) val,
                options(pure, nomem, nostack)
            );
        }
        out
    }
    #[cfg(not(all(target_arch = "aarch64", target_feature = "crc")))]
    {
        crc32c_u64_scalar(seed, val)
    }
}

#[no_mangle]
pub extern "C" fn yas_gralloc_crc32c_u32(seed: u32, val: u32) -> u32 {
    crc32c_u32_hw(seed, val)
}

#[no_mangle]
pub extern "C" fn yas_gralloc_crc32c_u64(seed: u32, val: u64) -> u32 {
    crc32c_u64_hw(seed, val)
}

/// Fast 64-bit pointer hash for `BufferManager::handles_map_` & `GrallocSnapHelper::handles_map_`.
#[no_mangle]
pub extern "C" fn yas_gralloc_hash_handle_ptr(handle_ptr: usize) -> usize {
    let p = handle_ptr as u64;
    let h1 = crc32c_u64_hw(0x9E37_79B9, p);
    let h2 = crc32c_u64_hw(h1, p.rotate_right(17));
    (((h1 as u64) << 32) | (h2 as u64)) as usize
}

/// Fast combined handle pointer + buffer ID cache hash.
#[no_mangle]
pub extern "C" fn yas_gralloc_hash_handle_id(handle_ptr: usize, buffer_id: u64) -> u64 {
    let h1 = crc32c_u64_hw(0x517C_C1B7, handle_ptr as u64);
    let h2 = crc32c_u64_hw(h1, buffer_id);
    ((h1 as u64) << 32) | (h2 as u64)
}

/// Fast hash for `SnapFormatDescriptor { format, modifier }`.
#[no_mangle]
pub extern "C" fn yas_gralloc_hash_format_desc(snap_format: u32, modifier: u32) -> usize {
    let key = (snap_format as u64) | ((modifier as u64) << 32);
    let h1 = crc32c_u64_hw(0x85EB_CA6B, key);
    let h2 = crc32c_u32_hw(h1, snap_format ^ modifier.rotate_left(13));
    (((h1 as u64) << 32) | (h2 as u64)) as usize
}

// =============================================================================
// 2. Compile-Time O(1) Format Property Table (`gr_utils.cpp`)
// =============================================================================
const FLAG_YUV: u16 = 1 << 0;
const FLAG_UNCOMPRESSED_RGB: u16 = 1 << 1;
const FLAG_GPU_DEPTH_STENCIL: u16 = 1 << 2;
const FLAG_UBWC_FMT: u16 = 1 << 3;
const FLAG_UBWC_SUPPORTED: u16 = 1 << 4;
const FLAG_UBWC_FLEX: u16 = 1 << 5;
const FLAG_HAS_ALPHA: u16 = 1 << 6;

#[derive(Copy, Clone)]
struct LowFmtMeta {
    flags: u16,
    bpp: u8,
    batch_size: u8,
}

const LOW_FMT_TABLE_LEN: usize = 0x150;

const LOW_FMT_TABLE: [LowFmtMeta; LOW_FMT_TABLE_LEN] = {
    let mut t = [LowFmtMeta {
        flags: 0,
        bpp: 0,
        batch_size: 1,
    }; LOW_FMT_TABLE_LEN];

    // Uncompressed RGB
    t[HAL_RGBA_8888 as usize] = LowFmtMeta {
        flags: FLAG_UNCOMPRESSED_RGB | FLAG_UBWC_SUPPORTED | FLAG_HAS_ALPHA,
        bpp: 4,
        batch_size: 1,
    };
    t[HAL_RGBX_8888 as usize] = LowFmtMeta {
        flags: FLAG_UNCOMPRESSED_RGB | FLAG_UBWC_SUPPORTED,
        bpp: 4,
        batch_size: 1,
    };
    t[HAL_RGB_888 as usize] = LowFmtMeta {
        flags: FLAG_UNCOMPRESSED_RGB,
        bpp: 3,
        batch_size: 1,
    };
    t[HAL_RGB_565 as usize] = LowFmtMeta {
        flags: FLAG_UNCOMPRESSED_RGB,
        bpp: 2,
        batch_size: 1,
    };
    t[HAL_BGRA_8888 as usize] = LowFmtMeta {
        flags: FLAG_UNCOMPRESSED_RGB | FLAG_HAS_ALPHA,
        bpp: 4,
        batch_size: 1,
    };
    t[HAL_RGBA_5551 as usize] = LowFmtMeta {
        flags: FLAG_UNCOMPRESSED_RGB | FLAG_HAS_ALPHA,
        bpp: 2,
        batch_size: 1,
    };
    t[HAL_RGBA_4444 as usize] = LowFmtMeta {
        flags: FLAG_UNCOMPRESSED_RGB | FLAG_HAS_ALPHA,
        bpp: 2,
        batch_size: 1,
    };
    t[HAL_RGBA_FP16 as usize] = LowFmtMeta {
        flags: FLAG_UNCOMPRESSED_RGB | FLAG_UBWC_SUPPORTED | FLAG_HAS_ALPHA,
        bpp: 8,
        batch_size: 1,
    };
    t[HAL_RGBA_1010102 as usize] = LowFmtMeta {
        flags: FLAG_UNCOMPRESSED_RGB | FLAG_UBWC_SUPPORTED | FLAG_HAS_ALPHA,
        bpp: 4,
        batch_size: 1,
    };
    t[HAL_AIDL_R_8 as usize] = LowFmtMeta {
        flags: FLAG_UNCOMPRESSED_RGB,
        bpp: 1,
        batch_size: 1,
    };
    t[HAL_QTI_R_8 as usize] = LowFmtMeta {
        flags: FLAG_UNCOMPRESSED_RGB,
        bpp: 1,
        batch_size: 1,
    };
    t[HAL_RG_88 as usize] = LowFmtMeta {
        flags: FLAG_UNCOMPRESSED_RGB,
        bpp: 2,
        batch_size: 1,
    };
    t[HAL_BGRX_8888 as usize] = LowFmtMeta {
        flags: FLAG_UNCOMPRESSED_RGB,
        bpp: 4,
        batch_size: 1,
    };
    t[HAL_BGR_565 as usize] = LowFmtMeta {
        flags: FLAG_UNCOMPRESSED_RGB | FLAG_UBWC_SUPPORTED,
        bpp: 2,
        batch_size: 1,
    };
    t[HAL_ARGB_2101010 as usize] = LowFmtMeta {
        flags: FLAG_UNCOMPRESSED_RGB | FLAG_HAS_ALPHA,
        bpp: 4,
        batch_size: 1,
    };
    t[HAL_RGBX_1010102 as usize] = LowFmtMeta {
        flags: FLAG_UNCOMPRESSED_RGB | FLAG_UBWC_SUPPORTED,
        bpp: 4,
        batch_size: 1,
    };
    t[HAL_XRGB_2101010 as usize] = LowFmtMeta {
        flags: FLAG_UNCOMPRESSED_RGB,
        bpp: 4,
        batch_size: 1,
    };
    t[HAL_BGRA_1010102 as usize] = LowFmtMeta {
        flags: FLAG_UNCOMPRESSED_RGB | FLAG_HAS_ALPHA,
        bpp: 4,
        batch_size: 1,
    };
    t[HAL_ABGR_2101010 as usize] = LowFmtMeta {
        flags: FLAG_UNCOMPRESSED_RGB | FLAG_HAS_ALPHA,
        bpp: 4,
        batch_size: 1,
    };
    t[HAL_BGRX_1010102 as usize] = LowFmtMeta {
        flags: FLAG_UNCOMPRESSED_RGB,
        bpp: 4,
        batch_size: 1,
    };
    t[HAL_XBGR_2101010 as usize] = LowFmtMeta {
        flags: FLAG_UNCOMPRESSED_RGB,
        bpp: 4,
        batch_size: 1,
    };
    t[HAL_BGR_888 as usize] = LowFmtMeta {
        flags: FLAG_UNCOMPRESSED_RGB,
        bpp: 3,
        batch_size: 1,
    };

    // Depth/Stencil (all 5 are also UBWC supported)
    t[HAL_DEPTH_16 as usize] = LowFmtMeta {
        flags: FLAG_GPU_DEPTH_STENCIL | FLAG_UBWC_SUPPORTED,
        bpp: 0,
        batch_size: 1,
    };
    t[HAL_DEPTH_24 as usize] = LowFmtMeta {
        flags: FLAG_GPU_DEPTH_STENCIL | FLAG_UBWC_SUPPORTED,
        bpp: 0,
        batch_size: 1,
    };
    t[HAL_DEPTH_24_STENCIL_8 as usize] = LowFmtMeta {
        flags: FLAG_GPU_DEPTH_STENCIL | FLAG_UBWC_SUPPORTED,
        bpp: 0,
        batch_size: 1,
    };
    t[HAL_DEPTH_32F as usize] = LowFmtMeta {
        flags: FLAG_GPU_DEPTH_STENCIL | FLAG_UBWC_SUPPORTED,
        bpp: 0,
        batch_size: 1,
    };
    t[HAL_STENCIL_8 as usize] = LowFmtMeta {
        flags: FLAG_GPU_DEPTH_STENCIL | FLAG_UBWC_SUPPORTED,
        bpp: 0,
        batch_size: 1,
    };

    // Low YUV / RAW / BLOB / Flex formats
    t[HAL_YCBCR_422_SP as usize].flags |= FLAG_YUV;
    t[HAL_YCRCB_420_SP as usize].flags |= FLAG_YUV;
    t[HAL_RAW16 as usize].flags |= FLAG_YUV;
    t[HAL_BLOB as usize].flags |= FLAG_YUV;
    t[HAL_RAW_OPAQUE as usize].flags |= FLAG_YUV;
    t[HAL_RAW10 as usize].flags |= FLAG_YUV;
    t[HAL_RAW12 as usize].flags |= FLAG_YUV;
    t[HAL_YCBCR_P010 as usize].flags |= FLAG_YUV;
    t[HAL_NV12_ENCODEABLE as usize].flags |= FLAG_YUV | FLAG_UBWC_SUPPORTED;
    t[HAL_YCBCR_420_SP as usize].flags |= FLAG_YUV;
    t[HAL_YCRCB_422_SP as usize].flags |= FLAG_YUV;
    t[HAL_NV21_ZSL as usize].flags |= FLAG_YUV;
    t[HAL_YCRCB_420_SP_VENUS as usize].flags |= FLAG_YUV;
    t[HAL_NV12_HEIF as usize].flags |= FLAG_YUV;
    t[HAL_CBYCRY_422_I as usize].flags |= FLAG_YUV;
    t[HAL_RAW8 as usize].flags |= FLAG_YUV;
    t[HAL_YCBCR_420_P010_UBWC as usize].flags |= FLAG_YUV | FLAG_UBWC_FMT;
    t[HAL_NV12_LINEAR_FLEX as usize].flags |= FLAG_YUV;
    t[HAL_NV12_UBWC_FLEX as usize] = LowFmtMeta {
        flags: FLAG_YUV | FLAG_UBWC_FMT | FLAG_UBWC_FLEX,
        bpp: 0,
        batch_size: 16,
    };
    t[HAL_MULTIPLANAR_FLEX as usize].flags |= FLAG_YUV;
    t[HAL_NV12_UBWC_FLEX_2_BATCH as usize] = LowFmtMeta {
        flags: FLAG_YUV | FLAG_UBWC_FMT | FLAG_UBWC_FLEX,
        bpp: 0,
        batch_size: 2,
    };
    t[HAL_NV12_UBWC_FLEX_4_BATCH as usize] = LowFmtMeta {
        flags: FLAG_YUV | FLAG_UBWC_FMT | FLAG_UBWC_FLEX,
        bpp: 0,
        batch_size: 4,
    };
    t[HAL_NV12_UBWC_FLEX_8_BATCH as usize] = LowFmtMeta {
        flags: FLAG_YUV | FLAG_UBWC_FMT | FLAG_UBWC_FLEX,
        bpp: 0,
        batch_size: 8,
    };
    t[HAL_NV12_FLEX_2_BATCH as usize].flags |= FLAG_YUV;
    t[HAL_NV12_FLEX_4_BATCH as usize].flags |= FLAG_YUV;
    t[HAL_NV12_FLEX_8_BATCH as usize].flags |= FLAG_YUV;

    t
};

#[inline(always)]
fn lookup_low_fmt(format: i32) -> Option<LowFmtMeta> {
    let idx = format as usize;
    if idx < LOW_FMT_TABLE_LEN {
        Some(LOW_FMT_TABLE[idx])
    } else {
        None
    }
}

#[no_mangle]
pub extern "C" fn yas_gralloc_is_yuv_format(format: i32) -> bool {
    if let Some(m) = lookup_low_fmt(format) {
        return (m.flags & FLAG_YUV) != 0;
    }
    matches!(
        format,
        HAL_YCBCR_420_SP_VENUS
            | HAL_YCBCR_420_SP_VENUS_UBWC
            | HAL_YCBCR_420_SP_4R_UBWC
            | HAL_YCRCB_420_SP_ADRENO
            | HAL_Y16
            | HAL_YV12
            | HAL_Y8
            | HAL_YCBCR_420_TP10_UBWC
            | HAL_YCBCR_420_P010_VENUS
    )
}

#[no_mangle]
pub extern "C" fn yas_gralloc_is_uncompressed_rgb_format(format: i32) -> bool {
    match lookup_low_fmt(format) {
        Some(m) => (m.flags & FLAG_UNCOMPRESSED_RGB) != 0,
        None => false,
    }
}

#[no_mangle]
pub extern "C" fn yas_gralloc_is_compressed_rgb_format(format: i32) -> bool {
    (HAL_ASTC_RGBA_FIRST..=HAL_ASTC_RGBA_LAST).contains(&format)
        || (HAL_ASTC_SRGB_FIRST..=HAL_ASTC_SRGB_LAST).contains(&format)
}

#[no_mangle]
pub extern "C" fn yas_gralloc_is_gpu_depth_stencil_format(format: i32) -> bool {
    match lookup_low_fmt(format) {
        Some(m) => (m.flags & FLAG_GPU_DEPTH_STENCIL) != 0,
        None => false,
    }
}

#[no_mangle]
pub extern "C" fn yas_gralloc_is_ubwc_format(format: i32) -> bool {
    if let Some(m) = lookup_low_fmt(format) {
        return (m.flags & FLAG_UBWC_FMT) != 0;
    }
    matches!(
        format,
        HAL_YCBCR_420_SP_VENUS_UBWC | HAL_YCBCR_420_SP_4R_UBWC | HAL_YCBCR_420_TP10_UBWC
    )
}

#[no_mangle]
pub extern "C" fn yas_gralloc_is_ubwc_supported(format: i32) -> bool {
    if let Some(m) = lookup_low_fmt(format) {
        return (m.flags & FLAG_UBWC_SUPPORTED) != 0;
    }
    format == HAL_YCBCR_420_SP_VENUS
}

#[no_mangle]
pub extern "C" fn yas_gralloc_is_ubwc_flex_format(format: i32) -> bool {
    match lookup_low_fmt(format) {
        Some(m) => (m.flags & FLAG_UBWC_FLEX) != 0,
        None => false,
    }
}

#[no_mangle]
pub extern "C" fn yas_gralloc_get_batch_size(format: i32) -> u32 {
    match lookup_low_fmt(format) {
        Some(m) => m.batch_size as u32,
        None => 1,
    }
}

#[no_mangle]
pub extern "C" fn yas_gralloc_get_bpp_uncompressed_rgb(format: i32) -> u32 {
    match lookup_low_fmt(format) {
        Some(m) => m.bpp as u32,
        None => 0,
    }
}

#[no_mangle]
pub extern "C" fn yas_gralloc_has_alpha_component(format: i32) -> bool {
    match lookup_low_fmt(format) {
        Some(m) => (m.flags & FLAG_HAS_ALPHA) != 0,
        None => false,
    }
}

#[no_mangle]
pub extern "C" fn yas_gralloc_is_only_gpu_usage(usage: u64) -> bool {
    ((usage & NON_GPU_USAGE_MASK) == 0) && ((usage & ONLY_GPU_USAGE_MASK) != 0)
}

#[no_mangle]
pub extern "C" fn yas_gralloc_adreno_alignment_required(usage: u64) -> bool {
    let gpu = (usage & (USAGE_GPU_TEXTURE | USAGE_GPU_RENDER_TARGET)) != 0;
    if !gpu {
        return false;
    }
    let video_hw = (usage & USAGE_QTI_VIDEO_HW) != 0
        && (usage & (USAGE_VIDEO_DECODER | USAGE_VIDEO_ENCODER)) != 0;
    let cpu_access = (usage & (USAGE_CPU_READ_MASK | USAGE_CPU_WRITE_MASK)) != 0;
    video_hw || !cpu_access
}

// =============================================================================
// 3. O(1) Dataspace <-> ColorMetaData / SnapDataspace / ColorSpace
// =============================================================================
const PRIMARIES_TO_DS: [u32; 13] = [
    0,                   // 0 unused
    DS_STANDARD_BT709,   // 1 BT709_5
    0,                   // 2
    0,                   // 3
    DS_STANDARD_BT470M,  // 4 BT470_6M
    DS_STANDARD_BT601_625, // 5 BT601_6_625
    DS_STANDARD_BT601_525, // 6 BT601_6_525
    0,                   // 7 SMPTE_240M
    DS_STANDARD_FILM,    // 8 GenericFilm
    DS_STANDARD_BT2020,  // 9 BT2020
    0,                   // 10 SMPTE_ST428
    DS_STANDARD_ADOBE_RGB, // 11 AdobeRGB
    DS_STANDARD_DCI_P3,  // 12 DCIP3
];

const TRANSFER_TO_DS: [u32; 19] = [
    0,                     // 0
    DS_TRANSFER_SRGB,      // 1 sRGB
    0,                     // 2
    0,                     // 3
    DS_TRANSFER_GAMMA2_2,  // 4 Gamma2_2
    DS_TRANSFER_GAMMA2_8,  // 5 Gamma2_8
    DS_TRANSFER_SMPTE_170M,// 6 SMPTE_170M
    0,                     // 7
    DS_TRANSFER_LINEAR,    // 8 Linear
    0, 0, 0, 0, 0, 0, 0,   // 9..15
    DS_TRANSFER_ST2084,    // 16 SMPTE_ST2084
    0,                     // 17
    DS_TRANSFER_HLG,       // 18 HLG
];

const RANGE_TO_DS: [u32; 3] = [
    DS_RANGE_LIMITED,  // 0 Limited
    DS_RANGE_FULL,     // 1 Full
    DS_RANGE_EXTENDED, // 2 Extended
];

const DS_STD_IDX_TO_PRIMARIES: [i32; 12] = [
    0,                         // 0 UNSPECIFIED
    QTI_PRIMARIES_BT709_5,     // 1 BT709
    QTI_PRIMARIES_BT601_6_625, // 2 BT601_625
    QTI_PRIMARIES_BT601_6_625, // 3 BT601_625_UNADJUSTED
    QTI_PRIMARIES_BT601_6_525, // 4 BT601_525
    QTI_PRIMARIES_BT601_6_525, // 5 BT601_525_UNADJUSTED
    QTI_PRIMARIES_BT2020,      // 6 BT2020
    0,                         // 7 BT2020_CONSTANT_LUMINANCE
    QTI_PRIMARIES_BT470_6M,    // 8 BT470M
    QTI_PRIMARIES_GENERIC_FILM,// 9 FILM
    QTI_PRIMARIES_DCIP3,       // 10 DCI_P3
    QTI_PRIMARIES_ADOBE_RGB,   // 11 ADOBE_RGB
];

const DS_XFER_IDX_TO_TRANSFER: [i32; 9] = [
    0,                       // 0 UNSPECIFIED
    QTI_TRANSFER_LINEAR,     // 1 LINEAR
    QTI_TRANSFER_SRGB,       // 2 SRGB
    QTI_TRANSFER_SMPTE_170M, // 3 SMPTE_170M
    QTI_TRANSFER_GAMMA2_2,   // 4 GAMMA2_2
    0,                       // 5 GAMMA2_6
    QTI_TRANSFER_GAMMA2_8,   // 6 GAMMA2_8
    QTI_TRANSFER_SMPTE_ST2084, // 7 ST2084
    QTI_TRANSFER_HLG,        // 8 HLG
];

const DS_RANGE_IDX_TO_RANGE: [i32; 4] = [
    -1,                 // 0 UNSPECIFIED
    QTI_RANGE_FULL,     // 1 FULL
    QTI_RANGE_LIMITED,  // 2 LIMITED
    QTI_RANGE_EXTENDED, // 3 EXTENDED
];

#[no_mangle]
pub unsafe extern "C" fn yas_gralloc_color_metadata_to_dataspace(
    primaries: i32,
    transfer: i32,
    range: i32,
    allow_st2084: bool,
    out_dataspace: *mut u32,
) -> i32 {
    if out_dataspace.is_null() {
        return YAS_GRALLOC_ERR_BAD_VALUE;
    }
    let p_idx = primaries as usize;
    let t_idx = transfer as usize;
    let r_idx = range as usize;
    if p_idx >= PRIMARIES_TO_DS.len() || t_idx >= TRANSFER_TO_DS.len() || r_idx >= RANGE_TO_DS.len()
    {
        return YAS_GRALLOC_ERR_UNSUPPORTED;
    }
    if !allow_st2084 && transfer == QTI_TRANSFER_SMPTE_ST2084 {
        return YAS_GRALLOC_ERR_UNSUPPORTED;
    }
    let dp = PRIMARIES_TO_DS[p_idx];
    let dt = TRANSFER_TO_DS[t_idx];
    if dp == 0 || dt == 0 {
        return YAS_GRALLOC_ERR_UNSUPPORTED;
    }
    let dr = RANGE_TO_DS[r_idx];
    // SAFETY: Caller guarantees valid non-null pointer.
    *out_dataspace = dp | dt | dr;
    YAS_GRALLOC_OK
}

#[no_mangle]
pub unsafe extern "C" fn yas_gralloc_dataspace_to_color_metadata(
    dataspace: u32,
    allow_st2084: bool,
    out_primaries: *mut i32,
    out_transfer: *mut i32,
    out_range: *mut i32,
) -> i32 {
    if out_primaries.is_null() || out_transfer.is_null() || out_range.is_null() {
        return YAS_GRALLOC_ERR_BAD_VALUE;
    }
    let p_idx = ((dataspace & DS_STANDARD_MASK) >> 16) as usize;
    let t_idx = ((dataspace & DS_TRANSFER_MASK) >> 22) as usize;
    let r_idx = ((dataspace & DS_RANGE_MASK) >> 27) as usize;

    if p_idx >= DS_STD_IDX_TO_PRIMARIES.len()
        || t_idx >= DS_XFER_IDX_TO_TRANSFER.len()
        || r_idx >= DS_RANGE_IDX_TO_RANGE.len()
    {
        return YAS_GRALLOC_ERR_UNSUPPORTED;
    }
    let p = DS_STD_IDX_TO_PRIMARIES[p_idx];
    let t = DS_XFER_IDX_TO_TRANSFER[t_idx];
    let r = DS_RANGE_IDX_TO_RANGE[r_idx];
    if p == 0 || t == 0 || r < 0 || (!allow_st2084 && t == QTI_TRANSFER_SMPTE_ST2084) {
        return YAS_GRALLOC_ERR_UNSUPPORTED;
    }
    // SAFETY: Caller guarantees valid non-null pointers.
    *out_primaries = p;
    *out_transfer = t;
    *out_range = r;
    YAS_GRALLOC_OK
}

#[no_mangle]
pub unsafe extern "C" fn yas_gralloc_dataspace_to_colorspace(
    primaries: i32,
    range: i32,
    out_colorspace: *mut u32,
) -> i32 {
    if out_colorspace.is_null() {
        return YAS_GRALLOC_ERR_BAD_VALUE;
    }
    let full = range != 0;
    let cs = match primaries {
        QTI_PRIMARIES_BT709_5 => HAL_CSC_ITU_R_709,
        QTI_PRIMARIES_BT601_6_625 | QTI_PRIMARIES_BT601_6_525 => {
            if full {
                HAL_CSC_ITU_R_601_FR
            } else {
                HAL_CSC_ITU_R_601
            }
        }
        QTI_PRIMARIES_BT2020 => {
            if full {
                HAL_CSC_ITU_R_2020_FR
            } else {
                HAL_CSC_ITU_R_2020
            }
        }
        _ => {
            // SAFETY: Valid non-null pointer checked above.
            *out_colorspace = 0;
            return YAS_GRALLOC_ERR_UNSUPPORTED;
        }
    };
    // SAFETY: Valid non-null pointer checked above.
    *out_colorspace = cs;
    YAS_GRALLOC_OK
}

#[no_mangle]
pub unsafe extern "C" fn yas_gralloc_colorspace_to_dataspace(
    color_space: u32,
    out_primaries: *mut i32,
    out_transfer: *mut i32,
    out_range: *mut i32,
) -> i32 {
    if out_primaries.is_null() || out_transfer.is_null() || out_range.is_null() {
        return YAS_GRALLOC_ERR_BAD_VALUE;
    }
    // SAFETY: Caller guarantees valid non-null pointers.
    *out_transfer = QTI_TRANSFER_SRGB;
    let (p, r) = match color_space {
        HAL_CSC_ITU_R_601 => (QTI_PRIMARIES_BT601_6_525, QTI_RANGE_LIMITED),
        HAL_CSC_ITU_R_601_FR => (QTI_PRIMARIES_BT601_6_525, QTI_RANGE_FULL),
        HAL_CSC_ITU_R_709 => (QTI_PRIMARIES_BT709_5, QTI_RANGE_LIMITED),
        HAL_CSC_ITU_R_709_FR => (QTI_PRIMARIES_BT709_5, QTI_RANGE_FULL),
        HAL_CSC_ITU_R_2020 => (QTI_PRIMARIES_BT2020, QTI_RANGE_LIMITED),
        HAL_CSC_ITU_R_2020_FR => (QTI_PRIMARIES_BT2020, QTI_RANGE_FULL),
        _ => return YAS_GRALLOC_ERR_BAD_VALUE,
    };
    *out_primaries = p;
    *out_range = r;
    YAS_GRALLOC_OK
}

// =============================================================================
// 4. O(1) Gralloc <-> SnapAlloc Format, Usage, UBWC Version & PlaneComponent
// =============================================================================

#[inline(always)]
fn is_explicit_ubwc_hal_format(hal_format: i32) -> bool {
    matches!(
        hal_format,
        HAL_YCBCR_420_SP_VENUS_UBWC
            | HAL_YCBCR_420_SP_4R_UBWC
            | HAL_YCBCR_420_TP10_UBWC
            | HAL_YCBCR_420_P010_UBWC
            | HAL_NV12_UBWC_FLEX
            | HAL_NV12_UBWC_FLEX_2_BATCH
            | HAL_NV12_UBWC_FLEX_4_BATCH
            | HAL_NV12_UBWC_FLEX_8_BATCH
    )
}

#[no_mangle]
pub unsafe extern "C" fn yas_gralloc_to_snap_format(
    hal_format: i32,
    out_snap_format: *mut u32,
    out_modifier: *mut u32,
    out_is_explicit_ubwc: *mut bool,
) -> i32 {
    if out_snap_format.is_null() || out_modifier.is_null() {
        return YAS_GRALLOC_ERR_BAD_VALUE;
    }

    // Explicit UBWC formats (deprecated path, checked first to match `gralloc_ubwc_to_snap_format_`)
    let explicit_ubwc: Option<(u32, u32)> = match hal_format {
        HAL_YCBCR_420_SP_VENUS_UBWC => Some((HAL_YCBCR_420_SP as u32, MOD_EXPLICIT_UBWC)),
        HAL_YCBCR_420_SP_4R_UBWC => Some((HAL_YCBCR_420_SP as u32, MOD_4R)),
        HAL_YCBCR_420_TP10_UBWC => Some((HAL_YCBCR_420_TP10_UBWC as u32, MOD_NONE)),
        HAL_YCBCR_420_P010_UBWC => Some((HAL_YCBCR_P010 as u32, MOD_EXPLICIT_UBWC)),
        HAL_NV12_UBWC_FLEX => Some((HAL_YCBCR_420_SP as u32, MOD_UBWC_FLEX)),
        HAL_NV12_UBWC_FLEX_2_BATCH => Some((HAL_YCBCR_420_SP as u32, MOD_UBWC_FLEX_2_BATCH)),
        HAL_NV12_UBWC_FLEX_4_BATCH => Some((HAL_YCBCR_420_SP as u32, MOD_UBWC_FLEX_4_BATCH)),
        HAL_NV12_UBWC_FLEX_8_BATCH => Some((HAL_YCBCR_420_SP as u32, MOD_UBWC_FLEX_8_BATCH)),
        _ => None,
    };
    if let Some((sf, sm)) = explicit_ubwc {
        *out_snap_format = sf;
        *out_modifier = sm;
        if !out_is_explicit_ubwc.is_null() {
            *out_is_explicit_ubwc = true;
        }
        return YAS_GRALLOC_OK;
    }
    if !out_is_explicit_ubwc.is_null() {
        *out_is_explicit_ubwc = false;
    }

    // Unsupported formats list
    if matches!(
        hal_format,
        HAL_R_16_UINT | HAL_RG_1616_UINT | HAL_RGBA_10101010
    ) {
        return YAS_GRALLOC_ERR_UNSUPPORTED;
    }

    // ASTC formats map 1:1 with MOD_NONE
    if yas_gralloc_is_compressed_rgb_format(hal_format) {
        *out_snap_format = hal_format as u32;
        *out_modifier = MOD_NONE;
        return YAS_GRALLOC_OK;
    }

    // Standard & QTI formats
    let mapped: Option<(u32, u32)> = match hal_format {
        // 1:1 identity formats (MOD_NONE)
        HAL_RGBA_8888
        | HAL_RGBX_8888
        | HAL_RGB_888
        | HAL_RGB_565
        | HAL_BGRA_8888
        | HAL_RGBA_5551
        | HAL_RGBA_4444
        | HAL_YCBCR_422_SP
        | HAL_YCRCB_420_SP
        | HAL_YCBCR_422_I
        | HAL_RGBA_FP16
        | HAL_RAW16
        | HAL_BLOB
        | HAL_IMPLEMENTATION_DEFINED
        | HAL_YCBCR_420_888
        | HAL_RAW_OPAQUE
        | HAL_RAW10
        | HAL_RAW12
        | HAL_RAW14
        | HAL_RGBA_1010102
        | HAL_DEPTH_16
        | HAL_DEPTH_24
        | HAL_DEPTH_24_STENCIL_8
        | HAL_DEPTH_32F
        | HAL_DEPTH_32F_STENCIL_8
        | HAL_STENCIL_8
        | HAL_YCBCR_P010
        | HAL_AIDL_R_8
        | HAL_YCBCR_420_SP
        | HAL_YCRCB_422_SP
        | HAL_RG_88
        | HAL_YCRCB_422_I
        | HAL_BGRX_8888
        | HAL_NV21_ZSL
        | HAL_BGR_565
        | HAL_ARGB_2101010
        | HAL_RGBX_1010102
        | HAL_XRGB_2101010
        | HAL_BGRA_1010102
        | HAL_ABGR_2101010
        | HAL_BGRX_1010102
        | HAL_XBGR_2101010
        | HAL_CBYCRY_422_I
        | HAL_BGR_888
        | HAL_RAW8
        | HAL_Y8
        | HAL_Y16
        | HAL_YV12 => Some((hal_format as u32, MOD_NONE)),

        // Modified / alias formats
        HAL_NV12_HEIF => Some((HAL_YCBCR_420_SP as u32, MOD_HEIF)),
        HAL_YCBCR_420_SP_VENUS => Some((HAL_YCBCR_420_SP as u32, MOD_VENUS)),
        HAL_NV12_ENCODEABLE => Some((HAL_YCBCR_420_SP as u32, MOD_ENCODEABLE)),
        HAL_YCBCR_420_SP_TILED => Some((HAL_YCBCR_420_SP as u32, MOD_TILED)),
        HAL_NV12_LINEAR_FLEX => Some((HAL_YCBCR_420_SP as u32, MOD_LINEAR_FLEX)),
        HAL_YCRCB_420_SP_VENUS => Some((HAL_YCRCB_420_SP as u32, MOD_VENUS)),
        HAL_YCRCB_420_SP_ADRENO => Some((HAL_YCRCB_420_SP as u32, MOD_ADRENO)),
        HAL_NV21_ENCODEABLE => Some((HAL_YCRCB_420_SP as u32, MOD_ENCODEABLE)),
        HAL_YCBCR_420_P010_VENUS => Some((HAL_YCBCR_P010 as u32, MOD_VENUS)),
        HAL_QTI_R_8 => Some((HAL_AIDL_R_8 as u32, MOD_FLEX)),
        _ => None,
    };

    if let Some((sf, sm)) = mapped {
        *out_snap_format = sf;
        *out_modifier = sm;
        YAS_GRALLOC_OK
    } else {
        YAS_GRALLOC_ERR_BAD_VALUE
    }
}

#[no_mangle]
pub unsafe extern "C" fn yas_snap_to_gralloc_format(
    snap_format: u32,
    modifier: u32,
    snap_usage: u64,
    prefer_ubwc_map: bool,
    out_hal_format: *mut i32,
) -> i32 {
    if out_hal_format.is_null() {
        return YAS_GRALLOC_ERR_BAD_VALUE;
    }

    if prefer_ubwc_map && (snap_usage & USAGE_QTI_ALLOC_UBWC) != 0 {
        let ubwc_hit: Option<i32> = match (snap_format as i32, modifier) {
            (HAL_YCBCR_420_SP, MOD_VENUS | MOD_EXPLICIT_UBWC) => Some(HAL_YCBCR_420_SP_VENUS_UBWC),
            (HAL_YCBCR_420_SP, MOD_4R) => Some(HAL_YCBCR_420_SP_4R_UBWC),
            (HAL_YCBCR_420_TP10_UBWC, MOD_NONE) => Some(HAL_YCBCR_420_TP10_UBWC),
            (HAL_YCBCR_P010, MOD_NONE | MOD_EXPLICIT_UBWC) => Some(HAL_YCBCR_420_P010_UBWC),
            (HAL_YCBCR_420_SP, MOD_UBWC_FLEX) => Some(HAL_NV12_UBWC_FLEX),
            (HAL_YCBCR_420_SP, MOD_UBWC_FLEX_2_BATCH) => Some(HAL_NV12_UBWC_FLEX_2_BATCH),
            (HAL_YCBCR_420_SP, MOD_UBWC_FLEX_4_BATCH) => Some(HAL_NV12_UBWC_FLEX_4_BATCH),
            (HAL_YCBCR_420_SP, MOD_UBWC_FLEX_8_BATCH) => Some(HAL_NV12_UBWC_FLEX_8_BATCH),
            _ => None,
        };
        if let Some(hf) = ubwc_hit {
            *out_hal_format = hf;
            return YAS_GRALLOC_OK;
        }
    }

    let sf = snap_format as i32;
    if modifier == MOD_NONE && yas_gralloc_is_compressed_rgb_format(sf) {
        *out_hal_format = sf;
        return YAS_GRALLOC_OK;
    }

    let hit: Option<i32> = match (sf, modifier) {
        (HAL_YCBCR_420_SP, MOD_NONE) => Some(HAL_YCBCR_420_SP),
        (HAL_YCBCR_420_SP, MOD_HEIF) => Some(HAL_NV12_HEIF),
        (HAL_YCBCR_420_SP, MOD_VENUS) => Some(HAL_YCBCR_420_SP_VENUS),
        (HAL_YCBCR_420_SP, MOD_ENCODEABLE) => Some(HAL_NV12_ENCODEABLE),
        (HAL_YCBCR_420_SP, MOD_TILED) => Some(HAL_YCBCR_420_SP_TILED),
        (HAL_YCBCR_420_SP, MOD_LINEAR_FLEX) => Some(HAL_NV12_LINEAR_FLEX),
        (HAL_YCBCR_420_SP, MOD_UBWC_FLEX) => Some(HAL_NV12_UBWC_FLEX),
        (HAL_YCBCR_420_SP, MOD_UBWC_FLEX_2_BATCH) => Some(HAL_NV12_UBWC_FLEX_2_BATCH),
        (HAL_YCBCR_420_SP, MOD_UBWC_FLEX_4_BATCH) => Some(HAL_NV12_UBWC_FLEX_4_BATCH),
        (HAL_YCBCR_420_SP, MOD_UBWC_FLEX_8_BATCH) => Some(HAL_NV12_UBWC_FLEX_8_BATCH),
        (HAL_YCBCR_420_SP, MOD_EXPLICIT_UBWC) => Some(HAL_YCBCR_420_SP_VENUS_UBWC),

        (HAL_YCRCB_420_SP, MOD_NONE) => Some(HAL_YCRCB_420_SP),
        (HAL_YCRCB_420_SP, MOD_VENUS) => Some(HAL_YCRCB_420_SP_VENUS),
        (HAL_YCRCB_420_SP, MOD_ADRENO) => Some(HAL_YCRCB_420_SP_ADRENO),
        (HAL_YCRCB_420_SP, MOD_ENCODEABLE) => Some(HAL_NV21_ENCODEABLE),

        (HAL_YCBCR_420_TP10_UBWC, MOD_NONE) => Some(HAL_YCBCR_420_TP10_UBWC),
        (HAL_YCBCR_P010, MOD_NONE) => Some(HAL_YCBCR_P010),
        (HAL_YCBCR_P010, MOD_VENUS) => Some(HAL_YCBCR_420_P010_VENUS),
        (HAL_YCBCR_P010, MOD_EXPLICIT_UBWC) => Some(HAL_YCBCR_420_P010_UBWC),

        (HAL_AIDL_R_8, MOD_NONE) => Some(HAL_AIDL_R_8),
        (HAL_AIDL_R_8, MOD_FLEX) => Some(HAL_QTI_R_8),

        (HAL_IMPLEMENTATION_DEFINED, MOD_NONE | MOD_VENUS | MOD_ENCODEABLE | MOD_HEIF) => {
            Some(HAL_IMPLEMENTATION_DEFINED)
        }
        (HAL_YCBCR_420_888, MOD_NONE | MOD_VENUS | MOD_ENCODEABLE | MOD_HEIF) => {
            Some(HAL_YCBCR_420_888)
        }

        (
            HAL_RGBA_8888
            | HAL_RGBX_8888
            | HAL_RGB_888
            | HAL_RGB_565
            | HAL_BGRA_8888
            | HAL_RGBA_5551
            | HAL_RGBA_4444
            | HAL_YCBCR_422_SP
            | HAL_YCBCR_422_I
            | HAL_RGBA_FP16
            | HAL_RAW16
            | HAL_BLOB
            | HAL_RAW_OPAQUE
            | HAL_RAW10
            | HAL_RAW12
            | HAL_RAW14
            | HAL_RGBA_1010102
            | HAL_DEPTH_16
            | HAL_DEPTH_24
            | HAL_DEPTH_24_STENCIL_8
            | HAL_DEPTH_32F
            | HAL_DEPTH_32F_STENCIL_8
            | HAL_STENCIL_8
            | HAL_YCRCB_422_SP
            | HAL_RG_88
            | HAL_YCRCB_422_I
            | HAL_BGRX_8888
            | HAL_NV21_ZSL
            | HAL_BGR_565
            | HAL_ARGB_2101010
            | HAL_RGBX_1010102
            | HAL_XRGB_2101010
            | HAL_BGRA_1010102
            | HAL_ABGR_2101010
            | HAL_BGRX_1010102
            | HAL_XBGR_2101010
            | HAL_CBYCRY_422_I
            | HAL_BGR_888
            | HAL_RAW8
            | HAL_Y8
            | HAL_Y16
            | HAL_YV12,
            MOD_NONE,
        ) => Some(sf),
        _ => None,
    };

    if let Some(hf) = hit {
        *out_hal_format = hf;
        YAS_GRALLOC_OK
    } else {
        YAS_GRALLOC_ERR_BAD_VALUE
    }
}

#[no_mangle]
pub unsafe extern "C" fn yas_snap_to_flat_format(
    snap_format: u32,
    modifier: u32,
    snap_usage: u64,
    out_flat_format: *mut u32,
) -> i32 {
    if out_flat_format.is_null() {
        return YAS_GRALLOC_ERR_BAD_VALUE;
    }

    let sf = snap_format as i32;
    let flat: Option<i32> = match (sf, modifier) {
        (HAL_YCBCR_420_SP, MOD_NONE) => Some(HAL_YCBCR_420_SP),
        (HAL_YCBCR_420_SP, MOD_HEIF) => Some(HAL_NV12_HEIF),
        (HAL_YCBCR_420_SP, MOD_VENUS) => Some(HAL_YCBCR_420_SP_VENUS),
        (HAL_YCBCR_420_SP, MOD_ENCODEABLE) => Some(HAL_NV12_ENCODEABLE),
        (HAL_YCBCR_420_SP, MOD_TILED) => Some(HAL_YCBCR_420_SP_TILED),
        (HAL_YCBCR_420_SP, MOD_LINEAR_FLEX) => Some(HAL_NV12_LINEAR_FLEX),

        (HAL_YCRCB_420_SP, MOD_NONE) => Some(HAL_YCRCB_420_SP),
        (HAL_YCRCB_420_SP, MOD_VENUS) => Some(HAL_YCRCB_420_SP_VENUS),
        (HAL_YCRCB_420_SP, MOD_ADRENO) => Some(HAL_YCRCB_420_SP_ADRENO),
        (HAL_YCRCB_420_SP, MOD_ENCODEABLE) => Some(HAL_NV21_ENCODEABLE),

        (HAL_YCBCR_420_TP10_UBWC, MOD_NONE) => Some(HAL_YCBCR_420_TP10_UBWC),
        (HAL_YCBCR_P010, MOD_NONE) => Some(HAL_YCBCR_P010),
        (HAL_YCBCR_P010, MOD_VENUS) => Some(HAL_YCBCR_420_P010_VENUS),

        (HAL_IMPLEMENTATION_DEFINED, MOD_NONE | MOD_VENUS | MOD_ENCODEABLE | MOD_HEIF) => {
            Some(HAL_IMPLEMENTATION_DEFINED)
        }
        (
            HAL_RGBA_8888
            | HAL_RGBX_8888
            | HAL_RGB_888
            | HAL_RGB_565
            | HAL_BGRA_8888
            | HAL_RGBA_5551
            | HAL_RGBA_4444
            | HAL_YCBCR_422_SP
            | HAL_YCBCR_422_I
            | HAL_RGBA_FP16
            | HAL_RAW16
            | HAL_BLOB
            | HAL_YCBCR_420_888
            | HAL_RAW_OPAQUE
            | HAL_RAW10
            | HAL_RAW12
            | HAL_RAW14
            | HAL_RGBA_1010102
            | HAL_DEPTH_16
            | HAL_DEPTH_24
            | HAL_DEPTH_24_STENCIL_8
            | HAL_DEPTH_32F
            | HAL_DEPTH_32F_STENCIL_8
            | HAL_STENCIL_8
            | HAL_AIDL_R_8
            | HAL_YCRCB_422_SP
            | HAL_RG_88
            | HAL_YCRCB_422_I
            | HAL_BGRX_8888
            | HAL_NV21_ZSL
            | HAL_BGR_565
            | HAL_ARGB_2101010
            | HAL_RGBX_1010102
            | HAL_XRGB_2101010
            | HAL_BGRA_1010102
            | HAL_ABGR_2101010
            | HAL_BGRX_1010102
            | HAL_XBGR_2101010
            | HAL_CBYCRY_422_I
            | HAL_BGR_888
            | HAL_RAW8
            | HAL_Y8
            | HAL_Y16
            | HAL_YV12,
            MOD_NONE,
        ) => Some(sf),
        _ => None,
    };

    if let Some(f) = flat {
        *out_flat_format = f as u32;
        return YAS_GRALLOC_OK;
    }

    if (snap_usage & USAGE_QTI_ALLOC_UBWC) != 0 {
        let ubwc_flat: Option<i32> = match (sf, modifier) {
            (HAL_YCBCR_420_SP, MOD_UBWC_FLEX) => Some(HAL_NV12_UBWC_FLEX),
            (HAL_YCBCR_420_SP, MOD_UBWC_FLEX_2_BATCH) => Some(HAL_NV12_UBWC_FLEX_2_BATCH),
            (HAL_YCBCR_420_SP, MOD_UBWC_FLEX_4_BATCH) => Some(HAL_NV12_UBWC_FLEX_4_BATCH),
            (HAL_YCBCR_420_SP, MOD_UBWC_FLEX_8_BATCH) => Some(HAL_NV12_UBWC_FLEX_8_BATCH),
            (HAL_YCBCR_420_SP, MOD_EXPLICIT_UBWC) => Some(HAL_YCBCR_420_SP_VENUS),
            (HAL_YCBCR_P010, MOD_EXPLICIT_UBWC) => Some(HAL_YCBCR_P010),
            _ => None,
        };
        if let Some(f) = ubwc_flat {
            *out_flat_format = f as u32;
            return YAS_GRALLOC_OK;
        }
    }

    YAS_GRALLOC_ERR_BAD_VALUE
}

/// Branchless O(1) Gralloc -> SnapAlloc usage bitmask translation.
#[no_mangle]
pub extern "C" fn yas_gralloc_to_snap_usage(gralloc_usage: u64, hal_format: i32) -> u64 {
    let mut snap_usage = gralloc_usage & KNOWN_NON_CPU_USAGE_MASK;
    if is_explicit_ubwc_hal_format(hal_format) {
        snap_usage |= USAGE_QTI_ALLOC_UBWC;
    } else {
        let cpu_r = gralloc_usage & USAGE_CPU_READ_MASK;
        let cpu_w = gralloc_usage & USAGE_CPU_WRITE_MASK;
        if cpu_r == USAGE_CPU_READ_RARELY || cpu_r == USAGE_CPU_READ_OFTEN {
            snap_usage |= cpu_r;
        }
        if cpu_w == USAGE_CPU_WRITE_RARELY || cpu_w == USAGE_CPU_WRITE_OFTEN {
            snap_usage |= cpu_w;
        }
    }
    snap_usage
}

/// Branchless O(1) SnapAlloc -> Gralloc usage bitmask translation.
#[no_mangle]
pub extern "C" fn yas_snap_to_gralloc_usage(snap_usage: u64) -> u64 {
    let mut gralloc_usage = snap_usage & KNOWN_NON_CPU_USAGE_MASK;
    let cpu_r = snap_usage & USAGE_CPU_READ_MASK;
    let cpu_w = snap_usage & USAGE_CPU_WRITE_MASK;
    if cpu_r == USAGE_CPU_READ_RARELY || cpu_r == USAGE_CPU_READ_OFTEN {
        gralloc_usage |= cpu_r;
    }
    if cpu_w == USAGE_CPU_WRITE_RARELY || cpu_w == USAGE_CPU_WRITE_OFTEN {
        gralloc_usage |= cpu_w;
    }
    gralloc_usage
}

#[no_mangle]
pub extern "C" fn yas_validate_gralloc_usage(gralloc_usage: u64) -> i32 {
    if (gralloc_usage & FUTURE_USAGE_RESERVED_MASK) != 0 {
        YAS_GRALLOC_ERR_BAD_VALUE
    } else {
        YAS_GRALLOC_OK
    }
}

#[no_mangle]
pub extern "C" fn yas_gralloc_to_snap_ubwc_version(gralloc_version: u32) -> u32 {
    match gralloc_version {
        0..=4 => gralloc_version,
        _ => 0xFF, // UBWC_VERSION_MAX
    }
}

#[no_mangle]
pub extern "C" fn yas_snap_to_gralloc_ubwc_version(snap_version: u32) -> u32 {
    match snap_version {
        0..=4 => snap_version,
        _ => 0xFF, // UBWC_MAX_VERSION
    }
}

/// Translates an array of `SnapPlaneLayoutComponentType` into a `gralloc::PlaneComponent` bitmask.
#[no_mangle]
pub unsafe extern "C" fn yas_snap_plane_component_to_gralloc_mask(
    component_types: *const u32,
    count: usize,
) -> i32 {
    if component_types.is_null() || count == 0 {
        return 0;
    }
    let slice = core::slice::from_raw_parts(component_types, count);
    let mut mask: u32 = 0;
    for &c in slice {
        mask |= match c {
            1 => 1 << 0,            // Y
            2 => 1 << 1,            // CB
            4 => 1 << 2,            // CR
            0x400 => 1 << 10,       // R
            0x800 => 1 << 11,       // G
            0x1000 => 1 << 12,      // B
            0x10_0000 => 1 << 30,   // RAW (1<<20 -> 1<<30)
            0x4000_0000 => 1 << 20, // A   (1<<30 -> 1<<20)
            0x8000_0000 => 1 << 31, // META
            _ => 0,
        };
    }
    mask as i32
}

// =============================================================================
// 5. ARM64 NEON PlaneLayout Conversion & Allocator Descriptor Batch Validation
// =============================================================================

#[no_mangle]
pub extern "C" fn yas_snap_format_is_raw_unpacked(snap_pixel_format: u32) -> bool {
    matches!(snap_pixel_format as i32, HAL_RAW10 | HAL_RAW12 | HAL_RAW14)
}

#[inline(always)]
#[allow(dead_code)]
fn convert_snap_plane_scalar(
    p: &YasSnapPlaneIn,
    width: u64,
    height: u64,
    raw_unpacked: bool,
) -> YasGrallocPlaneOut {
    let h_shift = ((p.horizontal_subsampling as u64) >> 1) & 63;
    let v_shift = ((p.vertical_subsampling as u64) >> 1) & 63;
    YasGrallocPlaneOut {
        offset_in_bytes: p.offset_in_bytes as i64,
        sample_increment_in_bits: if raw_unpacked {
            0
        } else {
            p.sample_increment_bits as i64
        },
        stride_in_bytes: p.horizontal_stride_in_bytes as i64,
        total_size_in_bytes: p.size_in_bytes as i64,
        horizontal_subsampling: p.horizontal_subsampling as i64,
        vertical_subsampling: p.vertical_subsampling as i64,
        width_in_samples: (width >> h_shift) as i64,
        height_in_samples: (height >> v_shift) as i64,
    }
}

/// Converts `SnapBufferLayout` planes into `GrallocPlaneLayout` scalar fields.
/// Uses ARM64 NEON (`vmovl_s32` / `vmovl_high_s32` / `vshlq_u64`) to widen 32-bit fields
/// and compute subsampled sample dimensions in parallel.
#[no_mangle]
pub unsafe extern "C" fn yas_convert_snap_planes_neon(
    in_planes: *const YasSnapPlaneIn,
    out_planes: *mut YasGrallocPlaneOut,
    plane_count: usize,
    width: u64,
    height: u64,
    raw_not_individually_packed: bool,
) {
    if in_planes.is_null() || out_planes.is_null() || plane_count == 0 {
        return;
    }
    let src = core::slice::from_raw_parts(in_planes, plane_count);
    let dst = core::slice::from_raw_parts_mut(out_planes, plane_count);

    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    {
        use core::arch::aarch64::*;
        let v_wh = vcombine_u64(vcreate_u64(width), vcreate_u64(height));
        for i in 0..plane_count {
            let p = &src[i];
            let s_inc = if raw_not_individually_packed {
                0
            } else {
                p.sample_increment_bits
            };
            let four_a: [i32; 4] = [
                p.offset_in_bytes,
                s_inc,
                p.horizontal_stride_in_bytes,
                p.size_in_bytes,
            ];
            let v32_a = vld1q_s32(four_a.as_ptr());
            let v64_lo = vmovl_s32(vget_low_s32(v32_a));
            let v64_hi = vmovl_high_s32(v32_a);

            let sub_pair: [i32; 2] = [p.horizontal_subsampling, p.vertical_subsampling];
            let v_sub32 = vld1_s32(sub_pair.as_ptr());
            let v_sub64 = vmovl_s32(v_sub32);
            // Negative shift count in `vshlq_u64` performs logical right shift by `(sub >> 1)`.
            let h_sh = -(((p.horizontal_subsampling as u64) >> 1) as i64);
            let v_sh = -(((p.vertical_subsampling as u64) >> 1) as i64);
            let sh_arr: [i64; 2] = [h_sh, v_sh];
            let v_sh_vec = vld1q_s64(sh_arr.as_ptr());
            let v_samples = vshlq_u64(v_wh, v_sh_vec);

            let mut ab = [0i64; 2];
            let mut cd = [0i64; 2];
            let mut sub_out = [0i64; 2];
            let mut samp_out = [0u64; 2];
            vst1q_s64(ab.as_mut_ptr(), v64_lo);
            vst1q_s64(cd.as_mut_ptr(), v64_hi);
            vst1q_s64(sub_out.as_mut_ptr(), v_sub64);
            vst1q_u64(samp_out.as_mut_ptr(), v_samples);

            dst[i] = YasGrallocPlaneOut {
                offset_in_bytes: ab[0],
                sample_increment_in_bits: ab[1],
                stride_in_bytes: cd[0],
                total_size_in_bytes: cd[1],
                horizontal_subsampling: sub_out[0],
                vertical_subsampling: sub_out[1],
                width_in_samples: samp_out[0] as i64,
                height_in_samples: samp_out[1] as i64,
            };
        }
        return;
    }

    #[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
    {
        for i in 0..plane_count {
            dst[i] = convert_snap_plane_scalar(&src[i], width, height, raw_not_individually_packed);
        }
    }
}

/// Converts `SnapBufferLayout` planes into `gralloc::PlaneLayoutInfo` geometry (`GetFormatLayout`).
/// Uses ARM64 NEON for vectorized shift/stride computation.
#[no_mangle]
pub unsafe extern "C" fn yas_convert_format_layout_planes_neon(
    in_planes: *const YasSnapPlaneIn,
    out_planes: *mut YasFormatLayoutPlaneOut,
    plane_count: usize,
) {
    if in_planes.is_null() || out_planes.is_null() || plane_count == 0 {
        return;
    }
    let src = core::slice::from_raw_parts(in_planes, plane_count);
    let dst = core::slice::from_raw_parts_mut(out_planes, plane_count);

    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    {
        use core::arch::aarch64::*;
        let mut i = 0;
        while i + 4 <= plane_count {
            let h_arr = [
                src[i].horizontal_subsampling as u32,
                src[i + 1].horizontal_subsampling as u32,
                src[i + 2].horizontal_subsampling as u32,
                src[i + 3].horizontal_subsampling as u32,
            ];
            let v_arr = [
                src[i].vertical_subsampling as u32,
                src[i + 1].vertical_subsampling as u32,
                src[i + 2].vertical_subsampling as u32,
                src[i + 3].vertical_subsampling as u32,
            ];
            let vh = vshrq_n_u32::<1>(vld1q_u32(h_arr.as_ptr()));
            let vv = vshrq_n_u32::<1>(vld1q_u32(v_arr.as_ptr()));
            let mut h_out = [0u32; 4];
            let mut v_out = [0u32; 4];
            vst1q_u32(h_out.as_mut_ptr(), vh);
            vst1q_u32(v_out.as_mut_ptr(), vv);

            for lane in 0..4 {
                let p = &src[i + lane];
                let step = p.sample_increment_bits / 8;
                let stride = if p.sample_increment_bits != 0 {
                    ((p.horizontal_stride_in_bytes as f32)
                        / ((p.sample_increment_bits as f32) / 8.0_f32)) as i32
                } else {
                    0
                };
                dst[i + lane] = YasFormatLayoutPlaneOut {
                    h_subsampling: h_out[lane],
                    v_subsampling: v_out[lane],
                    offset: p.offset_in_bytes as u32,
                    step,
                    stride,
                    stride_bytes: p.horizontal_stride_in_bytes,
                    scanlines: p.scanlines,
                    size: p.size_in_bytes as u32,
                };
            }
            i += 4;
        }
        while i < plane_count {
            let p = &src[i];
            let step = p.sample_increment_bits / 8;
            let stride = if p.sample_increment_bits != 0 {
                ((p.horizontal_stride_in_bytes as f32)
                    / ((p.sample_increment_bits as f32) / 8.0_f32)) as i32
            } else {
                0
            };
            dst[i] = YasFormatLayoutPlaneOut {
                h_subsampling: (p.horizontal_subsampling as u32) >> 1,
                v_subsampling: (p.vertical_subsampling as u32) >> 1,
                offset: p.offset_in_bytes as u32,
                step,
                stride,
                stride_bytes: p.horizontal_stride_in_bytes,
                scanlines: p.scanlines,
                size: p.size_in_bytes as u32,
            };
            i += 1;
        }
        return;
    }

    #[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
    {
        for i in 0..plane_count {
            let p = &src[i];
            let step = p.sample_increment_bits / 8;
            let stride = if p.sample_increment_bits != 0 {
                ((p.horizontal_stride_in_bytes as f32)
                    / ((p.sample_increment_bits as f32) / 8.0_f32)) as i32
            } else {
                0
            };
            dst[i] = YasFormatLayoutPlaneOut {
                h_subsampling: (p.horizontal_subsampling as u32) >> 1,
                v_subsampling: (p.vertical_subsampling as u32) >> 1,
                offset: p.offset_in_bytes as u32,
                step,
                stride,
                stride_bytes: p.horizontal_stride_in_bytes,
                scanlines: p.scanlines,
                size: p.size_in_bytes as u32,
            };
        }
    }
}

#[inline(always)]
fn validate_single_descriptor(d: &YasAllocDescriptor) -> i32 {
    if d.additional_options_count != 0 {
        return YAS_GRALLOC_ERR_UNSUPPORTED;
    }
    if d.count < 0 {
        return YAS_GRALLOC_ERR_BAD_VALUE;
    }
    if (d.usage & FUTURE_USAGE_RESERVED_MASK) != 0 {
        return YAS_GRALLOC_ERR_BAD_VALUE;
    }
    if matches!(
        d.format,
        HAL_R_16_UINT | HAL_RG_1616_UINT | HAL_RGBA_10101010
    ) {
        return YAS_GRALLOC_ERR_UNSUPPORTED;
    }
    YAS_GRALLOC_OK
}

/// Validates a single AIDL `BufferDescriptorInfo` for `QtiAllocatorAIDL::allocate2` / `isSupported`.
#[no_mangle]
pub unsafe extern "C" fn yas_validate_alloc_descriptor(desc: *const YasAllocDescriptor) -> i32 {
    if desc.is_null() {
        return YAS_GRALLOC_ERR_BAD_DESCRIPTOR;
    }
    validate_single_descriptor(&*desc)
}

/// Batch-validates `len` allocator descriptors using ARM64 NEON fast-path (4 descriptors/iter),
/// returning the number of valid descriptors (`YAS_GRALLOC_OK`).
#[no_mangle]
pub unsafe extern "C" fn yas_validate_alloc_descriptors_batch_neon(
    descs: *const YasAllocDescriptor,
    len: usize,
    out_status: *mut i32,
) -> usize {
    if descs.is_null() || out_status.is_null() || len == 0 {
        return 0;
    }
    let src = core::slice::from_raw_parts(descs, len);
    let out = core::slice::from_raw_parts_mut(out_status, len);
    let mut valid_count = 0usize;

    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    {
        use core::arch::aarch64::*;
        let v_zero32 = vdupq_n_u32(0);
        let v_res_mask = vdupq_n_u64(FUTURE_USAGE_RESERVED_MASK);
        let v_zero64 = vdupq_n_u64(0);
        let mut i = 0;
        while i + 4 <= len {
            // Fast-path NEON check: all 4 have additional_options_count == 0,
            // count >= 0, reserved usage bits == 0, and non-unsupported formats.
            let opts = [
                src[i].additional_options_count,
                src[i + 1].additional_options_count,
                src[i + 2].additional_options_count,
                src[i + 3].additional_options_count,
            ];
            let neg_counts = [
                (src[i].count < 0) as u32,
                (src[i + 1].count < 0) as u32,
                (src[i + 2].count < 0) as u32,
                (src[i + 3].count < 0) as u32,
            ];
            let v_opts = vld1q_u32(opts.as_ptr());
            let v_neg = vld1q_u32(neg_counts.as_ptr());
            let v_bad32 = vorrq_u32(v_opts, v_neg);

            let u_lo = [src[i].usage, src[i + 1].usage];
            let u_hi = [src[i + 2].usage, src[i + 3].usage];
            let bad_u_lo = vandq_u64(vld1q_u64(u_lo.as_ptr()), v_res_mask);
            let bad_u_hi = vandq_u64(vld1q_u64(u_hi.as_ptr()), v_res_mask);
            let all_ok_u = vandq_u64(vceqq_u64(bad_u_lo, v_zero64), vceqq_u64(bad_u_hi, v_zero64));
            let all_ok_32 = vceqq_u32(v_bad32, v_zero32);

            let fast_ok = vminvq_u32(all_ok_32) != 0
                && vgetq_lane_u64::<0>(all_ok_u) != 0
                && vgetq_lane_u64::<1>(all_ok_u) != 0
                && !matches!(src[i].format, HAL_R_16_UINT | HAL_RG_1616_UINT | HAL_RGBA_10101010)
                && !matches!(src[i + 1].format, HAL_R_16_UINT | HAL_RG_1616_UINT | HAL_RGBA_10101010)
                && !matches!(src[i + 2].format, HAL_R_16_UINT | HAL_RG_1616_UINT | HAL_RGBA_10101010)
                && !matches!(src[i + 3].format, HAL_R_16_UINT | HAL_RG_1616_UINT | HAL_RGBA_10101010);

            if fast_ok {
                vst1q_s32(out.as_mut_ptr().add(i), vdupq_n_s32(YAS_GRALLOC_OK));
                valid_count += 4;
            } else {
                for lane in 0..4 {
                    let st = validate_single_descriptor(&src[i + lane]);
                    out[i + lane] = st;
                    if st == YAS_GRALLOC_OK {
                        valid_count += 1;
                    }
                }
            }
            i += 4;
        }
        while i < len {
            let st = validate_single_descriptor(&src[i]);
            out[i] = st;
            if st == YAS_GRALLOC_OK {
                valid_count += 1;
            }
            i += 1;
        }
        return valid_count;
    }

    #[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
    {
        for i in 0..len {
            let st = validate_single_descriptor(&src[i]);
            out[i] = st;
            if st == YAS_GRALLOC_OK {
                valid_count += 1;
            }
        }
        valid_count
    }
}

// =============================================================================
// Unit Tests (`yasvara_gralloc_buf_rs_test`)
// =============================================================================
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_crc32c_known_vectors_and_handle_hashing() {
        // Known Castagnoli CRC32C check for 0x00000000 and 0x12345678
        assert_eq!(yas_gralloc_crc32c_u32(0, 0), 0);
        let c1 = yas_gralloc_crc32c_u32(0xFFFF_FFFF, 0x1234_5678);
        let c2 = crc32c_u32_scalar(0xFFFF_FFFF, 0x1234_5678);
        assert_eq!(c1, c2);
        assert_ne!(c1, 0);

        let c64 = yas_gralloc_crc32c_u64(0x1357_9BDF, 0x0123_4567_89AB_CDEF);
        assert_eq!(c64, crc32c_u64_scalar(0x1357_9BDF, 0x0123_4567_89AB_CDEF));

        // Adjacent 64-byte aligned heap pointers must hash to distinct values
        let h_a = yas_gralloc_hash_handle_ptr(0x7F00_0000_1000);
        let h_b = yas_gralloc_hash_handle_ptr(0x7F00_0000_1040);
        assert_ne!(h_a, h_b);

        let id_a = yas_gralloc_hash_handle_id(0x7F00_0000_1000, 1);
        let id_b = yas_gralloc_hash_handle_id(0x7F00_0000_1000, 2);
        assert_ne!(id_a, id_b);

        assert_ne!(
            yas_gralloc_hash_format_desc(HAL_YCBCR_420_SP as u32, MOD_NONE),
            yas_gralloc_hash_format_desc(HAL_YCBCR_420_SP as u32, MOD_VENUS)
        );
    }

    #[test]
    fn test_format_classification_and_bpp() {
        assert!(yas_gralloc_is_uncompressed_rgb_format(HAL_RGBA_8888));
        assert!(yas_gralloc_is_uncompressed_rgb_format(HAL_AIDL_R_8));
        assert!(yas_gralloc_is_uncompressed_rgb_format(HAL_QTI_R_8));
        assert!(!yas_gralloc_is_uncompressed_rgb_format(HAL_YCBCR_420_SP));

        assert_eq!(yas_gralloc_get_bpp_uncompressed_rgb(HAL_RGBA_FP16), 8);
        assert_eq!(yas_gralloc_get_bpp_uncompressed_rgb(HAL_RGBA_8888), 4);
        assert_eq!(yas_gralloc_get_bpp_uncompressed_rgb(HAL_RGB_888), 3);
        assert_eq!(yas_gralloc_get_bpp_uncompressed_rgb(HAL_RGB_565), 2);
        assert_eq!(yas_gralloc_get_bpp_uncompressed_rgb(HAL_AIDL_R_8), 1);
        assert_eq!(yas_gralloc_get_bpp_uncompressed_rgb(0x9999), 0);

        assert!(yas_gralloc_has_alpha_component(HAL_RGBA_8888));
        assert!(yas_gralloc_has_alpha_component(HAL_RGBA_1010102));
        assert!(!yas_gralloc_has_alpha_component(HAL_RGBX_8888));

        assert!(yas_gralloc_is_compressed_rgb_format(HAL_ASTC_RGBA_FIRST));
        assert!(yas_gralloc_is_compressed_rgb_format(HAL_ASTC_SRGB_LAST));
        assert!(!yas_gralloc_is_compressed_rgb_format(HAL_RGBA_8888));

        assert!(yas_gralloc_is_yuv_format(HAL_YCBCR_420_SP_VENUS_UBWC));
        assert!(yas_gralloc_is_yuv_format(HAL_YV12));
        assert!(yas_gralloc_is_yuv_format(HAL_NV12_UBWC_FLEX_8_BATCH));
        assert!(!yas_gralloc_is_yuv_format(HAL_RGBA_8888));

        assert!(yas_gralloc_is_gpu_depth_stencil_format(HAL_DEPTH_24_STENCIL_8));
        assert!(yas_gralloc_is_ubwc_supported(HAL_RGBA_8888));
        assert!(yas_gralloc_is_ubwc_supported(HAL_YCBCR_420_SP_VENUS));
        assert!(!yas_gralloc_is_ubwc_supported(HAL_RGB_888));

        assert!(yas_gralloc_is_ubwc_format(HAL_YCBCR_420_TP10_UBWC));
        assert!(yas_gralloc_is_ubwc_flex_format(HAL_NV12_UBWC_FLEX_4_BATCH));
        assert_eq!(yas_gralloc_get_batch_size(HAL_NV12_UBWC_FLEX), 16);
        assert_eq!(yas_gralloc_get_batch_size(HAL_NV12_UBWC_FLEX_8_BATCH), 8);
        assert_eq!(yas_gralloc_get_batch_size(HAL_RGBA_8888), 1);
    }

    #[test]
    fn test_snap_format_and_usage_roundtrip() {
        let mut sf = 0u32;
        let mut sm = 0u32;
        let mut explicit_ubwc = false;

        // Standard RGB roundtrip
        assert_eq!(
            unsafe { yas_gralloc_to_snap_format(HAL_RGBA_8888, &mut sf, &mut sm, &mut explicit_ubwc) },
            YAS_GRALLOC_OK
        );
        assert_eq!((sf, sm, explicit_ubwc), (HAL_RGBA_8888 as u32, MOD_NONE, false));
        let mut hf = 0i32;
        assert_eq!(
            unsafe { yas_snap_to_gralloc_format(sf, sm, 0, false, &mut hf) },
            YAS_GRALLOC_OK
        );
        assert_eq!(hf, HAL_RGBA_8888);

        // Explicit UBWC NV12 Venus
        assert_eq!(
            unsafe {
                yas_gralloc_to_snap_format(
                    HAL_YCBCR_420_SP_VENUS_UBWC,
                    &mut sf,
                    &mut sm,
                    &mut explicit_ubwc,
                )
            },
            YAS_GRALLOC_OK
        );
        assert_eq!(
            (sf, sm, explicit_ubwc),
            (HAL_YCBCR_420_SP as u32, MOD_EXPLICIT_UBWC, true)
        );
        let mut flat = 0u32;
        assert_eq!(
            unsafe { yas_snap_to_flat_format(sf, sm, USAGE_QTI_ALLOC_UBWC, &mut flat) },
            YAS_GRALLOC_OK
        );
        assert_eq!(flat, HAL_YCBCR_420_SP_VENUS as u32);

        // Unsupported formats
        assert_eq!(
            unsafe { yas_gralloc_to_snap_format(HAL_R_16_UINT, &mut sf, &mut sm, &mut explicit_ubwc) },
            YAS_GRALLOC_ERR_UNSUPPORTED
        );

        // Usage bitmask translation
        let gr_usage = USAGE_CPU_READ_OFTEN | USAGE_GPU_TEXTURE | USAGE_COMPOSER_OVERLAY | USAGE_QTI_ALLOC_UBWC;
        let snap_u = yas_gralloc_to_snap_usage(gr_usage, HAL_RGBA_8888);
        assert_eq!(snap_u, gr_usage);
        assert_eq!(yas_snap_to_gralloc_usage(snap_u), gr_usage);

        // Explicit UBWC strips CPU flags and forces QTI_ALLOC_UBWC
        let ubwc_u = yas_gralloc_to_snap_usage(
            USAGE_CPU_READ_OFTEN | USAGE_GPU_TEXTURE,
            HAL_YCBCR_420_SP_VENUS_UBWC,
        );
        assert_eq!(ubwc_u, USAGE_GPU_TEXTURE | USAGE_QTI_ALLOC_UBWC);

        // Reserved bits 33..47 validation
        assert_eq!(yas_validate_gralloc_usage(gr_usage), YAS_GRALLOC_OK);
        assert_eq!(yas_validate_gralloc_usage(1u64 << 35), YAS_GRALLOC_ERR_BAD_VALUE);
    }

    #[test]
    fn test_dataspace_and_colorspace_translation() {
        let mut ds = 0u32;
        assert_eq!(
            unsafe {
                yas_gralloc_color_metadata_to_dataspace(
                    QTI_PRIMARIES_BT2020,
                    QTI_TRANSFER_SMPTE_ST2084,
                    QTI_RANGE_LIMITED,
                    true,
                    &mut ds,
                )
            },
            YAS_GRALLOC_OK
        );
        assert_eq!(ds, DS_STANDARD_BT2020 | DS_TRANSFER_ST2084 | DS_RANGE_LIMITED);

        // gr_buf_mgr / gr_utils mode disallows ST2084
        assert_eq!(
            unsafe {
                yas_gralloc_color_metadata_to_dataspace(
                    QTI_PRIMARIES_BT2020,
                    QTI_TRANSFER_SMPTE_ST2084,
                    QTI_RANGE_LIMITED,
                    false,
                    &mut ds,
                )
            },
            YAS_GRALLOC_ERR_UNSUPPORTED
        );

        // Roundtrip dataspace -> color metadata
        let (mut p, mut t, mut r) = (0, 0, 0);
        assert_eq!(
            unsafe { yas_gralloc_dataspace_to_color_metadata(ds, true, &mut p, &mut t, &mut r) },
            YAS_GRALLOC_OK
        );
        assert_eq!((p, t, r), (QTI_PRIMARIES_BT2020, QTI_TRANSFER_SMPTE_ST2084, QTI_RANGE_LIMITED));

        // ColorSpace roundtrip
        let mut cs = 0u32;
        assert_eq!(
            unsafe { yas_gralloc_dataspace_to_colorspace(QTI_PRIMARIES_BT2020, QTI_RANGE_FULL, &mut cs) },
            YAS_GRALLOC_OK
        );
        assert_eq!(cs, HAL_CSC_ITU_R_2020_FR);
        assert_eq!(
            unsafe { yas_gralloc_colorspace_to_dataspace(HAL_CSC_ITU_R_2020_FR, &mut p, &mut t, &mut r) },
            YAS_GRALLOC_OK
        );
        assert_eq!((p, t, r), (QTI_PRIMARIES_BT2020, QTI_TRANSFER_SRGB, QTI_RANGE_FULL));
    }

    #[test]
    fn test_plane_layout_neon_conversion() {
        let in_planes = [
            YasSnapPlaneIn {
                offset_in_bytes: 0,
                sample_increment_bits: 8,
                horizontal_stride_in_bytes: 1920,
                scanlines: 1088,
                size_in_bytes: 1920 * 1088,
                horizontal_subsampling: 1,
                vertical_subsampling: 1,
                component_count: 1,
            },
            YasSnapPlaneIn {
                offset_in_bytes: 1920 * 1088,
                sample_increment_bits: 16,
                horizontal_stride_in_bytes: 1920,
                scanlines: 544,
                size_in_bytes: 1920 * 544,
                horizontal_subsampling: 2,
                vertical_subsampling: 2,
                component_count: 2,
            },
        ];
        let mut out = [YasGrallocPlaneOut::default(); 2];
        unsafe {
            yas_convert_snap_planes_neon(in_planes.as_ptr(), out.as_mut_ptr(), 2, 1920, 1080, false);
        }
        assert_eq!(out[0].width_in_samples, 1920);
        assert_eq!(out[0].height_in_samples, 1080);
        assert_eq!(out[0].sample_increment_in_bits, 8);
        assert_eq!(out[1].width_in_samples, 960);
        assert_eq!(out[1].height_in_samples, 540);
        assert_eq!(out[1].offset_in_bytes, 1920 * 1088);

        // RAW10 non-individually-packed zeroes sampleIncrementInBits
        assert!(yas_snap_format_is_raw_unpacked(HAL_RAW10 as u32));
        unsafe {
            yas_convert_snap_planes_neon(in_planes.as_ptr(), out.as_mut_ptr(), 1, 4000, 3000, true);
        }
        assert_eq!(out[0].sample_increment_in_bits, 0);

        // FormatLayout conversion
        let mut fmt_out = [YasFormatLayoutPlaneOut::default(); 2];
        unsafe {
            yas_convert_format_layout_planes_neon(in_planes.as_ptr(), fmt_out.as_mut_ptr(), 2);
        }
        assert_eq!(fmt_out[0].h_subsampling, 0);
        assert_eq!(fmt_out[0].step, 1);
        assert_eq!(fmt_out[0].stride, 1920);
        assert_eq!(fmt_out[1].h_subsampling, 1);
        assert_eq!(fmt_out[1].step, 2);
        assert_eq!(fmt_out[1].stride, 960);
    }

    #[test]
    fn test_allocator_descriptor_batch_validation() {
        let descs = [
            YasAllocDescriptor {
                width: 1080,
                height: 2400,
                layer_count: 1,
                format: HAL_RGBA_8888,
                usage: USAGE_GPU_TEXTURE | USAGE_COMPOSER_OVERLAY,
                reserved_size: 0,
                additional_options_count: 0,
                count: 3,
            },
            YasAllocDescriptor {
                width: 1920,
                height: 1080,
                layer_count: 1,
                format: HAL_YCBCR_420_888,
                usage: USAGE_VIDEO_DECODER,
                reserved_size: 0,
                additional_options_count: 1, // unsupported
                count: 1,
            },
            YasAllocDescriptor {
                width: 640,
                height: 480,
                layer_count: 1,
                format: HAL_RGBA_8888,
                usage: 1u64 << 40, // reserved bit
                reserved_size: 0,
                additional_options_count: 0,
                count: 1,
            },
            YasAllocDescriptor {
                width: 256,
                height: 256,
                layer_count: 1,
                format: HAL_R_16_UINT, // unsupported format
                usage: USAGE_GPU_TEXTURE,
                reserved_size: 0,
                additional_options_count: 0,
                count: 1,
            },
            YasAllocDescriptor {
                width: 512,
                height: 512,
                layer_count: 1,
                format: HAL_RGBA_FP16,
                usage: USAGE_GPU_RENDER_TARGET,
                reserved_size: 0,
                additional_options_count: 0,
                count: 2,
            },
        ];
        let mut status = [0i32; 5];
        let valid = unsafe {
            yas_validate_alloc_descriptors_batch_neon(descs.as_ptr(), descs.len(), status.as_mut_ptr())
        };
        assert_eq!(valid, 2);
        assert_eq!(status[0], YAS_GRALLOC_OK);
        assert_eq!(status[1], YAS_GRALLOC_ERR_UNSUPPORTED);
        assert_eq!(status[2], YAS_GRALLOC_ERR_BAD_VALUE);
        assert_eq!(status[3], YAS_GRALLOC_ERR_UNSUPPORTED);
        assert_eq!(status[4], YAS_GRALLOC_OK);
    }

    #[test]
    fn test_plane_component_and_ubwc_version() {
        let comps = [1u32, 2u32, 4u32]; // Y | CB | CR
        let mask = unsafe { yas_snap_plane_component_to_gralloc_mask(comps.as_ptr(), comps.len()) };
        assert_eq!(mask, (1 << 0) | (1 << 1) | (1 << 2));

        let rgba = [0x400u32, 0x800, 0x1000, 0x4000_0000];
        let mask_rgba = unsafe { yas_snap_plane_component_to_gralloc_mask(rgba.as_ptr(), rgba.len()) };
        assert_eq!(mask_rgba, (1 << 10) | (1 << 11) | (1 << 12) | (1 << 20));

        assert_eq!(yas_gralloc_to_snap_ubwc_version(4), 4);
        assert_eq!(yas_gralloc_to_snap_ubwc_version(99), 0xFF);
        assert_eq!(yas_snap_to_gralloc_ubwc_version(3), 3);
        assert_eq!(yas_snap_to_gralloc_ubwc_version(99), 0xFF);
    }
}
