// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! `#![no_std]` zero-allocation Rust hotpath core for `QtiMapper4`,
//! `QtiMapperExtensions`, and `QtiMapperExtensions2`.
//!
//! Target: POCO F7 (`onyx`, SM8735 / Snapdragon 8s Gen 4, ARMv9.2-A).
//! - Compile-time ARMv8 CRC32C (`__crc32c*`) and ARM64 NEON (`core::arch::aarch64`)
//!   with zero SVE/SVE2 and zero runtime `getauxval`.
//! - Bit-identical scalar fallback on non-AArch64 host test builds.

#![cfg_attr(not(test), no_std)]
#![allow(clippy::missing_safety_doc)]

use core::ffi::c_void;
use core::ptr;

#[cfg(all(feature = "standalone", not(test)))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    #[cfg(target_arch = "aarch64")]
    // SAFETY: Intentional unrecoverable hardware trap on panic.
    unsafe {
        core::arch::asm!("brk #1", options(noreturn, nomem, nostack));
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        extern "C" {
            fn abort() -> !;
        }
        // SAFETY: Standard C abort never returns.
        unsafe {
            abort();
        }
    }
}

// ============================================================================
// Constants (ABI-locked to QtiGralloc / Gralloc4 / HIDL Mapper 4.0)
// ============================================================================

pub const DESCRIPTOR_SIZE_V4: usize = 42;
pub const DESCRIPTOR_MAGIC_V1_0: u32 = 0x7631_2E30; // "v1.0"
const DESCRIPTOR_NAME_LEN_SIZE: usize = 8;
const DESCRIPTOR_MIN_PACKET_SIZE: usize = DESCRIPTOR_SIZE_V4 + DESCRIPTOR_NAME_LEN_SIZE; // 50
const DESCRIPTOR_FIXED_WRITTEN_SIZE: usize = 44; // magic(4)+name_len(8)+w(4)+h(4)+lc(4)+fmt(4)+usage(8)+rsvd(8)

pub const META_NS_UNKNOWN: u8 = 0;
pub const META_NS_STANDARD: u8 = 1;
pub const META_NS_VENDOR_QTI: u8 = 2;

pub const ERR_NONE: i32 = 0;
pub const ERR_BAD_DESCRIPTOR: i32 = 1;
pub const ERR_BAD_BUFFER: i32 = 2;
pub const ERR_BAD_VALUE: i32 = 3;
pub const ERR_NO_RESOURCES: i32 = 5;
pub const ERR_UNSUPPORTED: i32 = 7;

pub const CUSTOM_DIM_RESOLVED: u8 = 0;
pub const CUSTOM_DIM_NEEDS_INTERLACED_UBWC_ALIGN: u8 = 1;

const STANDARD_METADATA_NS: &[u8] = b"android.hardware.graphics.common.StandardMetadataType";
const VENDOR_QTI_NS: &[u8] = b"QTI";

// Usage flags
const GRALLOC_USAGE_SW_READ_MASK: u64 = 0x0000_000F;
const GRALLOC_USAGE_SW_WRITE_MASK: u64 = 0x0000_00F0;
const GRALLOC_USAGE_PROTECTED: u64 = 1u64 << 14;
const BUFFER_USAGE_GPU_TEXTURE: u64 = 1u64 << 8;
const BUFFER_USAGE_GPU_RENDER_TARGET: u64 = 1u64 << 9;
const BUFFER_USAGE_COMPOSER_CLIENT_TARGET: u64 = 1u64 << 12;
const GRALLOC_USAGE_PRIVATE_ALLOC_UBWC: u64 = 1u64 << 28;
const GRALLOC_USAGE_PRIVATE_ALLOC_UBWC_PI: u64 = 1u64 << 49;

// Private handle flags
const PRIV_FLAGS_UBWC_ALIGNED: i32 = 0x0800_0000;
const PRIV_FLAGS_UBWC_ALIGNED_PI: i32 = 0x4000_0000;

// HAL pixel formats
const HAL_PIXEL_FORMAT_RGBA_8888: i32 = 1;
const HAL_PIXEL_FORMAT_RGBX_8888: i32 = 2;
const HAL_PIXEL_FORMAT_YV12: i32 = 0x3231_5659;
const HAL_PIXEL_FORMAT_YCRCB_420_SP: i32 = 0x11; // NV21
const HAL_PIXEL_FORMAT_YCBCR_420_888: i32 = 0x23;
const HAL_PIXEL_FORMAT_RGBA_FP16: i32 = 22;
const HAL_PIXEL_FORMAT_RGBA_1010102: i32 = 43;
const HAL_PIXEL_FORMAT_DEPTH_16: i32 = 48;
const HAL_PIXEL_FORMAT_DEPTH_24: i32 = 49;
const HAL_PIXEL_FORMAT_DEPTH_24_STENCIL_8: i32 = 50;
const HAL_PIXEL_FORMAT_DEPTH_32F: i32 = 51;
const HAL_PIXEL_FORMAT_STENCIL_8: i32 = 53;
const HAL_PIXEL_FORMAT_YCBCR_420_P010: i32 = 0x36;
const HAL_PIXEL_FORMAT_NV12_ENCODEABLE: i32 = 0x102;
const HAL_PIXEL_FORMAT_YCBCR_420_SP: i32 = 0x109;
const HAL_PIXEL_FORMAT_BGR_565: i32 = 0x115;
const HAL_PIXEL_FORMAT_RGBX_1010102: i32 = 0x118;
const HAL_PIXEL_FORMAT_YCBCR_420_P010_UBWC: i32 = 0x124;
const HAL_PIXEL_FORMAT_NV12_UBWC_FLEX: i32 = 0x126;
const HAL_PIXEL_FORMAT_NV12_UBWC_FLEX_2_BATCH: i32 = 0x128;
const HAL_PIXEL_FORMAT_NV12_UBWC_FLEX_4_BATCH: i32 = 0x129;
const HAL_PIXEL_FORMAT_NV12_UBWC_FLEX_8_BATCH: i32 = 0x130;
const HAL_PIXEL_FORMAT_YCBCR_420_SP_VENUS: i32 = 0x7FA3_0C04;
const HAL_PIXEL_FORMAT_YCBCR_420_SP_VENUS_UBWC: i32 = 0x7FA3_0C06;
const HAL_PIXEL_FORMAT_YCBCR_420_SP_4R_UBWC: i32 = 0x7FA3_0C07;
const HAL_PIXEL_FORMAT_YCBCR_420_TP10_UBWC: i32 = 0x7FA3_0C09;
const HAL_PIXEL_FORMAT_YCBCR_420_P010_VENUS: i32 = 0x7FA3_0C0A;

// Color primaries & legacy HAL_CSC_* values
const COLOR_PRIMARIES_BT709_5: i32 = 1;
const COLOR_PRIMARIES_BT601_6_625: i32 = 5;
const COLOR_PRIMARIES_BT601_6_525: i32 = 6;
const COLOR_PRIMARIES_BT2020: i32 = 9;

pub const HAL_CSC_ITU_R_601: i32 = 0;
pub const HAL_CSC_ITU_R_601_FR: i32 = 1;
pub const HAL_CSC_ITU_R_709: i32 = 2;
pub const HAL_CSC_ITU_R_2020: i32 = 3;
pub const HAL_CSC_ITU_R_2020_FR: i32 = 4;
pub const HAL_CSC_ITU_R_709_FR: i32 = 5;

// Multi-view bitmasks (QtiGrallocMetadata.h)
const QTI_PRIV_VIEW_MASK_ALL: u32 = 0x0000_0001 | 0x0000_0002 | 0x0000_0004 | 0x0000_0008;

// ============================================================================
// ABI-locked POD Structs
// ============================================================================

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct YasDescriptorFields {
    pub width: u32,
    pub height: u32,
    pub layer_count: u32,
    pub format: u32,
    pub usage: u64,
    pub reserved_size: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct YasPlaneLayoutInfo {
    pub component: i32,
    pub h_subsampling: u32,
    pub v_subsampling: u32,
    pub offset: u32,
    pub pixel_increment: i32,
    pub stride: i32,
    pub stride_bytes: i32,
    pub scanlines: i32,
    pub size: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct YasYCbCrLayout {
    pub y: *mut c_void,
    pub cb: *mut c_void,
    pub cr: *mut c_void,
    pub y_stride: u32,
    pub c_stride: u32,
    pub chroma_step: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct YasYuvPlaneMath {
    pub y_offset: u32,
    pub cb_offset: u32,
    pub cr_offset: u32,
    pub y_stride: u32,
    pub c_stride: u32,
    pub chroma_step: u32,
    pub total_size: u32,
}

// ============================================================================
// 1. HW CRC32C (Castagnoli 0x82F63B78) & NEON Memory Primitives
// ============================================================================

const fn make_crc32c_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut j = 0;
        while j < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0x82F6_3B78;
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

#[inline]
const fn crc32c_const(seed: u32, bytes: &[u8]) -> u32 {
    let mut crc = !seed;
    let mut i = 0usize;
    while i < bytes.len() {
        let idx = ((crc ^ (bytes[i] as u32)) & 0xFF) as usize;
        crc = (crc >> 8) ^ CRC32C_TABLE[idx];
        i += 1;
    }
    !crc
}

const STANDARD_METADATA_NS_CRC: u32 = crc32c_const(0, STANDARD_METADATA_NS);
const VENDOR_QTI_NS_CRC: u32 = crc32c_const(0, VENDOR_QTI_NS);

/// Hardware-accelerated CRC32C (Castagnoli) using compile-time ARMv8 `__crc32c*`
/// intrinsics on `aarch64+crc` (zero `getauxval`), with bit-identical scalar fallback.
#[inline]
pub fn crc32c_hw(seed: u32, data: &[u8]) -> u32 {
    #[cfg(all(target_arch = "aarch64", target_feature = "crc"))]
    {
        use core::arch::aarch64::{__crc32cb, __crc32cd, __crc32ch, __crc32cw};
        let mut crc = !seed;
        let mut ptr = data.as_ptr();
        let mut rem = data.len();

        // SAFETY: Pointer reads are strictly bounded by `rem` within `data`,
        // unaligned reads are valid via `read_unaligned`, and `+crc` is enabled at compile time.
        unsafe {
            while rem >= 8 {
                let v = ptr::read_unaligned(ptr as *const u64);
                crc = __crc32cd(crc, v);
                ptr = ptr.add(8);
                rem -= 8;
            }
            if rem >= 4 {
                let v = ptr::read_unaligned(ptr as *const u32);
                crc = __crc32cw(crc, v);
                ptr = ptr.add(4);
                rem -= 4;
            }
            if rem >= 2 {
                let v = ptr::read_unaligned(ptr as *const u16);
                crc = __crc32ch(crc, v);
                ptr = ptr.add(2);
                rem -= 2;
            }
            if rem == 1 {
                crc = __crc32cb(crc, *ptr);
            }
        }
        !crc
    }
    #[cfg(not(all(target_arch = "aarch64", target_feature = "crc")))]
    {
        crc32c_const(seed, data)
    }
}

/// Fast byte-slice equality using ARM64 NEON 128-bit vector compares on `aarch64+neon`.
#[inline]
fn bytes_eq_fast(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    {
        use core::arch::aarch64::{vceqq_u8, vld1q_u8, vminvq_u8};
        let mut i = 0usize;
        let len = a.len();
        // SAFETY: `i + 16 <= len` guarantees both slices have 16 readable bytes.
        unsafe {
            while i + 16 <= len {
                let va = vld1q_u8(a.as_ptr().add(i));
                let vb = vld1q_u8(b.as_ptr().add(i));
                if vminvq_u8(vceqq_u8(va, vb)) == 0 {
                    return false;
                }
                i += 16;
            }
        }
        while i < len {
            if a[i] != b[i] {
                return false;
            }
            i += 1;
        }
        true
    }
    #[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
    {
        a == b
    }
}

/// Fast non-overlapping copy using ARM64 NEON 128-bit vector loads/stores on `aarch64+neon`.
#[inline]
unsafe fn copy_nonoverlapping_fast(src: *const u8, dst: *mut u8, len: usize) {
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    {
        use core::arch::aarch64::{vld1q_u8, vst1q_u8};
        let mut i = 0usize;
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

/// Classifies a HIDL `MetadataType.name` byte slice using length + HW CRC32C + NEON verify.
#[inline]
pub fn classify_metadata_ns(name: &[u8]) -> u8 {
    match name.len() {
        3 => {
            if crc32c_hw(0, name) == VENDOR_QTI_NS_CRC && bytes_eq_fast(name, VENDOR_QTI_NS) {
                META_NS_VENDOR_QTI
            } else {
                META_NS_UNKNOWN
            }
        }
        53 => {
            // Length of "android.hardware.graphics.common.StandardMetadataType" is 53 bytes.
            if crc32c_hw(0, name) == STANDARD_METADATA_NS_CRC
                && bytes_eq_fast(name, STANDARD_METADATA_NS)
            {
                META_NS_STANDARD
            } else {
                META_NS_UNKNOWN
            }
        }
        _ => META_NS_UNKNOWN,
    }
}

// ============================================================================
// 2. Descriptor Validation, Encode & Decode (Zero-Alloc)
// ============================================================================

#[inline]
pub fn validate_descriptor_info(
    width: u32,
    height: u32,
    layer_count: u32,
    format: i32,
    bpp: i32,
) -> bool {
    if width == 0 || height == 0 || format <= 0 || layer_count == 0 {
        return false;
    }
    let effective_bpp: u32 = if bpp <= 0 { 1 } else { bpp as u32 };
    match width.checked_mul(effective_bpp) {
        Some(row_bytes) => row_bytes.checked_mul(height).is_some(),
        None => false,
    }
}

#[inline]
pub const fn descriptor_encoded_size(name_len: usize) -> Option<usize> {
    DESCRIPTOR_MIN_PACKET_SIZE.checked_add(name_len)
}

#[inline]
pub fn encode_descriptor(
    fields: &YasDescriptorFields,
    name: &[u8],
    out: &mut [u8],
) -> bool {
    let required = match descriptor_encoded_size(name.len()) {
        Some(sz) => sz,
        None => return false,
    };
    if out.len() < required {
        return false;
    }

    let mut idx = 0usize;
    out[idx..idx + 4].copy_from_slice(&DESCRIPTOR_MAGIC_V1_0.to_ne_bytes());
    idx += 4;

    let name_len_u64 = name.len() as u64;
    out[idx..idx + 8].copy_from_slice(&name_len_u64.to_ne_bytes());
    idx += 8;

    if !name.is_empty() {
        // SAFETY: `name` and `out[idx..idx + name.len()]` are disjoint slices within bounds.
        unsafe {
            copy_nonoverlapping_fast(name.as_ptr(), out.as_mut_ptr().add(idx), name.len());
        }
        idx += name.len();
    }

    out[idx..idx + 4].copy_from_slice(&fields.width.to_ne_bytes());
    idx += 4;
    out[idx..idx + 4].copy_from_slice(&fields.height.to_ne_bytes());
    idx += 4;
    out[idx..idx + 4].copy_from_slice(&fields.layer_count.to_ne_bytes());
    idx += 4;
    out[idx..idx + 4].copy_from_slice(&fields.format.to_ne_bytes());
    idx += 4;
    out[idx..idx + 8].copy_from_slice(&fields.usage.to_ne_bytes());
    idx += 8;
    out[idx..idx + 8].copy_from_slice(&fields.reserved_size.to_ne_bytes());
    idx += 8;

    // Zero trailing padding bytes (6 bytes for kBufferDescriptorSizeV4 = 42 + 8 - 44).
    debug_assert_eq!(idx, DESCRIPTOR_FIXED_WRITTEN_SIZE + name.len());
    for b in &mut out[idx..required] {
        *b = 0;
    }
    true
}

#[inline]
pub fn decode_descriptor(in_buf: &[u8]) -> Result<(YasDescriptorFields, &[u8]), i32> {
    if in_buf.len() < DESCRIPTOR_MIN_PACKET_SIZE {
        return Err(ERR_BAD_DESCRIPTOR);
    }

    let magic = u32::from_ne_bytes([in_buf[0], in_buf[1], in_buf[2], in_buf[3]]);
    if magic != DESCRIPTOR_MAGIC_V1_0 {
        return Err(ERR_BAD_DESCRIPTOR);
    }

    let name_size_u64 = u64::from_ne_bytes([
        in_buf[4], in_buf[5], in_buf[6], in_buf[7], in_buf[8], in_buf[9], in_buf[10], in_buf[11],
    ]);
    let name_size = usize::try_from(name_size_u64).map_err(|_| ERR_BAD_DESCRIPTOR)?;
    let expected_len = descriptor_encoded_size(name_size).ok_or(ERR_BAD_DESCRIPTOR)?;
    if in_buf.len() != expected_len {
        return Err(ERR_BAD_DESCRIPTOR);
    }

    let name_start = 12usize;
    let name_end = name_start + name_size;
    let name_slice = &in_buf[name_start..name_end];

    let f = &in_buf[name_end..];
    let width = u32::from_ne_bytes([f[0], f[1], f[2], f[3]]);
    let height = u32::from_ne_bytes([f[4], f[5], f[6], f[7]]);
    let layer_count = u32::from_ne_bytes([f[8], f[9], f[10], f[11]]);
    let format = u32::from_ne_bytes([f[12], f[13], f[14], f[15]]);
    let usage = u64::from_ne_bytes([f[16], f[17], f[18], f[19], f[20], f[21], f[22], f[23]]);
    let reserved_size =
        u64::from_ne_bytes([f[24], f[25], f[26], f[27], f[28], f[29], f[30], f[31]]);

    Ok((
        YasDescriptorFields {
            width,
            height,
            layer_count,
            format,
            usage,
            reserved_size,
        },
        name_slice,
    ))
}

#[inline]
pub const fn validate_access_region(
    left: i32,
    top: i32,
    width: i32,
    height: i32,
    buf_width: i32,
    buf_height: i32,
) -> bool {
    if left < 0 || top < 0 || width < 0 || height < 0 || buf_width < 0 || buf_height < 0 {
        return false;
    }
    let Some(right) = left.checked_add(width) else {
        return false;
    };
    let Some(bottom) = top.checked_add(height) else {
        return false;
    };
    right <= buf_width && bottom <= buf_height
}

#[inline]
pub const fn is_protected_content(usage: u64) -> u64 {
    if (usage & GRALLOC_USAGE_PROTECTED) != 0
        && (usage & GRALLOC_USAGE_SW_READ_MASK) == 0
        && (usage & GRALLOC_USAGE_SW_WRITE_MASK) == 0
    {
        1
    } else {
        0
    }
}

// ============================================================================
// 3. UBWC & ColorSpace Classification
// ============================================================================

#[inline]
pub const fn is_ubwc_flex_format(format: i32) -> bool {
    matches!(
        format,
        HAL_PIXEL_FORMAT_NV12_UBWC_FLEX
            | HAL_PIXEL_FORMAT_NV12_UBWC_FLEX_2_BATCH
            | HAL_PIXEL_FORMAT_NV12_UBWC_FLEX_4_BATCH
            | HAL_PIXEL_FORMAT_NV12_UBWC_FLEX_8_BATCH
    )
}

#[inline]
pub const fn is_ubwc_format(format: i32) -> bool {
    matches!(
        format,
        HAL_PIXEL_FORMAT_YCBCR_420_SP_VENUS_UBWC
            | HAL_PIXEL_FORMAT_YCBCR_420_SP_4R_UBWC
            | HAL_PIXEL_FORMAT_YCBCR_420_TP10_UBWC
            | HAL_PIXEL_FORMAT_YCBCR_420_P010_UBWC
    ) || is_ubwc_flex_format(format)
}

#[inline]
pub const fn is_gpu_depth_stencil_format(format: i32) -> bool {
    matches!(
        format,
        HAL_PIXEL_FORMAT_DEPTH_16
            | HAL_PIXEL_FORMAT_DEPTH_24
            | HAL_PIXEL_FORMAT_DEPTH_24_STENCIL_8
            | HAL_PIXEL_FORMAT_DEPTH_32F
            | HAL_PIXEL_FORMAT_STENCIL_8
    )
}

#[inline]
pub const fn is_ubwc_supported_format(format: i32) -> bool {
    matches!(
        format,
        HAL_PIXEL_FORMAT_BGR_565
            | HAL_PIXEL_FORMAT_RGBA_8888
            | HAL_PIXEL_FORMAT_RGBX_8888
            | HAL_PIXEL_FORMAT_NV12_ENCODEABLE
            | HAL_PIXEL_FORMAT_YCBCR_420_SP_VENUS
            | HAL_PIXEL_FORMAT_RGBA_1010102
            | HAL_PIXEL_FORMAT_RGBX_1010102
            | HAL_PIXEL_FORMAT_DEPTH_16
            | HAL_PIXEL_FORMAT_DEPTH_24
            | HAL_PIXEL_FORMAT_DEPTH_24_STENCIL_8
            | HAL_PIXEL_FORMAT_DEPTH_32F
            | HAL_PIXEL_FORMAT_STENCIL_8
            | HAL_PIXEL_FORMAT_RGBA_FP16
    )
}

#[inline]
pub const fn cpu_can_access(usage: u64) -> bool {
    (usage & (GRALLOC_USAGE_SW_READ_MASK | GRALLOC_USAGE_SW_WRITE_MASK)) != 0
}

#[inline]
pub const fn is_ubwc_from_priv_flags(priv_flags: i32) -> bool {
    (priv_flags & (PRIV_FLAGS_UBWC_ALIGNED | PRIV_FLAGS_UBWC_ALIGNED_PI)) != 0
}

#[inline]
pub const fn classify_ubwc(
    format: i32,
    usage: u64,
    gpu_supports_ubwc: bool,
    ubwcp_enabled: bool,
) -> bool {
    if ubwcp_enabled || is_ubwc_format(format) {
        return true;
    }

    let ubwc_usage = (usage & GRALLOC_USAGE_PRIVATE_ALLOC_UBWC) != 0
        || (usage & GRALLOC_USAGE_PRIVATE_ALLOC_UBWC_PI) != 0
        || (usage & BUFFER_USAGE_COMPOSER_CLIENT_TARGET) != 0;

    if (ubwc_usage && is_ubwc_supported_format(format)) || is_gpu_depth_stencil_format(format) {
        let gpu_used =
            (usage & (BUFFER_USAGE_GPU_TEXTURE | BUFFER_USAGE_GPU_RENDER_TARGET)) != 0;
        let enable = !gpu_used || gpu_supports_ubwc;
        return enable && !cpu_can_access(usage);
    }

    false
}

#[inline]
pub const fn classify_color_space(color_primaries: i32, range: i32, fallback_csc: i32) -> i32 {
    match color_primaries {
        COLOR_PRIMARIES_BT709_5 => {
            if range != 0 {
                HAL_CSC_ITU_R_709_FR
            } else {
                HAL_CSC_ITU_R_709
            }
        }
        COLOR_PRIMARIES_BT601_6_525 | COLOR_PRIMARIES_BT601_6_625 => {
            if range != 0 {
                HAL_CSC_ITU_R_601_FR
            } else {
                HAL_CSC_ITU_R_601
            }
        }
        COLOR_PRIMARIES_BT2020 => {
            if range != 0 {
                HAL_CSC_ITU_R_2020_FR
            } else {
                HAL_CSC_ITU_R_2020
            }
        }
        _ => fallback_csc,
    }
}

// ============================================================================
// 4. Custom Dimensions, YUV Plane Math & NEON PlaneLayout Copy/Validation
// ============================================================================

#[inline]
pub const fn resolve_custom_dimensions(
    width: i32,
    height: i32,
    has_crop: bool,
    crop_right: i32,
    crop_bottom: i32,
    interlaced: bool,
    format: i32,
) -> (u8, i32, i32, i32) {
    if has_crop {
        return (CUSTOM_DIM_RESOLVED, crop_right, crop_bottom, 0);
    }
    if interlaced && is_ubwc_format(format) {
        let field_h = (height.saturating_add(1)) >> 1;
        return (CUSTOM_DIM_NEEDS_INTERLACED_UBWC_ALIGN, width, height, field_h);
    }
    (CUSTOM_DIM_RESOLVED, width, height, 0)
}

#[inline]
const fn align_up_u32(val: u32, align: u32) -> Option<u32> {
    if align == 0 || !align.is_power_of_two() {
        return None;
    }
    match val.checked_add(align - 1) {
        Some(v) => Some(v & !(align - 1)),
        None => None,
    }
}

/// Computes linear YUV plane offsets, strides, chroma step, and total size
/// with checked arithmetic (zero overflow UB).
#[inline]
pub const fn compute_yuv_plane_layout(
    format: i32,
    aligned_w: u32,
    aligned_h: u32,
    interlaced: bool,
) -> Option<YasYuvPlaneMath> {
    if aligned_w == 0 || aligned_h == 0 {
        return None;
    }

    let eff_h = if interlaced {
        match aligned_h.checked_add(1) {
            Some(v) => v >> 1,
            None => return None,
        }
    } else {
        aligned_h
    };
    if eff_h == 0 {
        return None;
    }

    match format {
        // Semi-planar 8-bit 4:2:0 (CbCr: NV12 / Venus / 420_888)
        HAL_PIXEL_FORMAT_NV12_ENCODEABLE
        | HAL_PIXEL_FORMAT_YCBCR_420_SP
        | HAL_PIXEL_FORMAT_YCBCR_420_888
        | HAL_PIXEL_FORMAT_YCBCR_420_SP_VENUS => {
            let y_stride = aligned_w;
            let c_stride = aligned_w;
            let y_size = match y_stride.checked_mul(eff_h) {
                Some(v) => v,
                None => return None,
            };
            let c_height = match eff_h.checked_add(1) {
                Some(v) => v >> 1,
                None => return None,
            };
            let c_size = match c_stride.checked_mul(c_height) {
                Some(v) => v,
                None => return None,
            };
            let total = match y_size.checked_add(c_size) {
                Some(v) => v,
                None => return None,
            };
            let cr_offset = match y_size.checked_add(1) {
                Some(v) => v,
                None => return None,
            };
            Some(YasYuvPlaneMath {
                y_offset: 0,
                cb_offset: y_size,
                cr_offset,
                y_stride,
                c_stride,
                chroma_step: 2,
                total_size: total,
            })
        }
        // Semi-planar 8-bit 4:2:0 (CrCb: NV21)
        HAL_PIXEL_FORMAT_YCRCB_420_SP => {
            let y_stride = aligned_w;
            let c_stride = aligned_w;
            let y_size = match y_stride.checked_mul(eff_h) {
                Some(v) => v,
                None => return None,
            };
            let c_height = match eff_h.checked_add(1) {
                Some(v) => v >> 1,
                None => return None,
            };
            let c_size = match c_stride.checked_mul(c_height) {
                Some(v) => v,
                None => return None,
            };
            let total = match y_size.checked_add(c_size) {
                Some(v) => v,
                None => return None,
            };
            let cb_offset = match y_size.checked_add(1) {
                Some(v) => v,
                None => return None,
            };
            Some(YasYuvPlaneMath {
                y_offset: 0,
                cb_offset,
                cr_offset: y_size,
                y_stride,
                c_stride,
                chroma_step: 2,
                total_size: total,
            })
        }
        // Planar 8-bit 4:2:0 (Y, Cr, Cb: YV12, 16-byte aligned chroma stride)
        HAL_PIXEL_FORMAT_YV12 => {
            let y_stride = match align_up_u32(aligned_w, 16) {
                Some(v) => v,
                None => return None,
            };
            let c_stride = match align_up_u32(y_stride >> 1, 16) {
                Some(v) => v,
                None => return None,
            };
            let y_size = match y_stride.checked_mul(eff_h) {
                Some(v) => v,
                None => return None,
            };
            let c_height = match eff_h.checked_add(1) {
                Some(v) => v >> 1,
                None => return None,
            };
            let c_plane_size = match c_stride.checked_mul(c_height) {
                Some(v) => v,
                None => return None,
            };
            let cb_offset = match y_size.checked_add(c_plane_size) {
                Some(v) => v,
                None => return None,
            };
            let total = match cb_offset.checked_add(c_plane_size) {
                Some(v) => v,
                None => return None,
            };
            Some(YasYuvPlaneMath {
                y_offset: 0,
                cb_offset,
                cr_offset: y_size,
                y_stride,
                c_stride,
                chroma_step: 1,
                total_size: total,
            })
        }
        // Semi-planar 10-bit (16-bit container) 4:2:0 (P010 / P010_VENUS)
        HAL_PIXEL_FORMAT_YCBCR_420_P010 | HAL_PIXEL_FORMAT_YCBCR_420_P010_VENUS => {
            let y_stride = match aligned_w.checked_mul(2) {
                Some(v) => v,
                None => return None,
            };
            let c_stride = y_stride;
            let y_size = match y_stride.checked_mul(eff_h) {
                Some(v) => v,
                None => return None,
            };
            let c_height = match eff_h.checked_add(1) {
                Some(v) => v >> 1,
                None => return None,
            };
            let c_size = match c_stride.checked_mul(c_height) {
                Some(v) => v,
                None => return None,
            };
            let total = match y_size.checked_add(c_size) {
                Some(v) => v,
                None => return None,
            };
            let cr_offset = match y_size.checked_add(2) {
                Some(v) => v,
                None => return None,
            };
            Some(YasYuvPlaneMath {
                y_offset: 0,
                cb_offset: y_size,
                cr_offset,
                y_stride,
                c_stride,
                chroma_step: 4,
                total_size: total,
            })
        }
        _ => None,
    }
}

/// Validates and copies `count` `YasPlaneLayoutInfo` structs using NEON 128-bit lanes.
#[inline]
pub fn copy_plane_layouts(
    src: &[YasPlaneLayoutInfo],
    dst: &mut [YasPlaneLayoutInfo],
    total_size: u32,
) -> bool {
    if src.len() > dst.len() {
        return false;
    }
    // Validate bounds on each plane when total_size > 0
    if total_size > 0 {
        for p in src {
            if p.stride_bytes < 0 || p.scanlines < 0 {
                return false;
            }
            if let Some(end) = p.offset.checked_add(p.size) {
                if end > total_size {
                    return false;
                }
            } else {
                return false;
            }
        }
    }
    let byte_len = src.len() * core::mem::size_of::<YasPlaneLayoutInfo>();
    if byte_len > 0 {
        // SAFETY: `src` and `dst` are valid non-overlapping slices of `YasPlaneLayoutInfo` (POD).
        unsafe {
            copy_nonoverlapping_fast(
                src.as_ptr() as *const u8,
                dst.as_mut_ptr() as *mut u8,
                byte_len,
            );
        }
    }
    true
}

// ============================================================================
// 5. QtiMapperExtensions2 Helpers
// ============================================================================

#[inline]
pub const fn validate_multiview_mask(view_mask: u32) -> bool {
    view_mask != 0 && (view_mask & !QTI_PRIV_VIEW_MASK_ALL) == 0
}

#[inline]
pub const fn map_ext2_error(snap_error: i32) -> i32 {
    match snap_error {
        0 => ERR_NONE,
        1 => ERR_BAD_DESCRIPTOR,
        2 => ERR_BAD_BUFFER,
        3 => ERR_BAD_VALUE,
        5 => ERR_NO_RESOURCES,
        _ => ERR_UNSUPPORTED,
    }
}

// ============================================================================
// extern "C" FFI Exports
// ============================================================================

#[no_mangle]
pub unsafe extern "C" fn yas_m4_crc32c(seed: u32, data: *const u8, len: usize) -> u32 {
    if data.is_null() || len == 0 {
        return seed;
    }
    let slice = core::slice::from_raw_parts(data, len);
    crc32c_hw(seed, slice)
}

#[no_mangle]
pub unsafe extern "C" fn yas_m4_classify_metadata_ns(name: *const u8, len: usize) -> u8 {
    if name.is_null() || len == 0 {
        return META_NS_UNKNOWN;
    }
    let slice = core::slice::from_raw_parts(name, len);
    classify_metadata_ns(slice)
}

#[no_mangle]
pub unsafe extern "C" fn yas_m4_is_supported_metadata_ns(name: *const u8, len: usize) -> bool {
    yas_m4_classify_metadata_ns(name, len) != META_NS_UNKNOWN
}

#[no_mangle]
pub extern "C" fn yas_m4_validate_descriptor_info(
    width: u32,
    height: u32,
    layer_count: u32,
    format: i32,
    bpp: i32,
) -> bool {
    validate_descriptor_info(width, height, layer_count, format, bpp)
}

#[no_mangle]
pub extern "C" fn yas_m4_descriptor_encoded_size(name_len: usize) -> usize {
    descriptor_encoded_size(name_len).unwrap_or(0)
}

#[no_mangle]
pub unsafe extern "C" fn yas_m4_encode_descriptor(
    fields: *const YasDescriptorFields,
    name_ptr: *const u8,
    name_len: usize,
    out_buf: *mut u8,
    out_cap: usize,
) -> bool {
    if fields.is_null() || out_buf.is_null() || (name_len > 0 && name_ptr.is_null()) {
        return false;
    }
    let name = if name_len == 0 {
        &[][..]
    } else {
        core::slice::from_raw_parts(name_ptr, name_len)
    };
    let out = core::slice::from_raw_parts_mut(out_buf, out_cap);
    encode_descriptor(&*fields, name, out)
}

#[no_mangle]
pub unsafe extern "C" fn yas_m4_decode_descriptor(
    in_buf: *const u8,
    in_len: usize,
    out_fields: *mut YasDescriptorFields,
    out_name_ptr: *mut *const u8,
    out_name_len: *mut usize,
) -> i32 {
    if in_buf.is_null() || out_fields.is_null() || out_name_ptr.is_null() || out_name_len.is_null()
    {
        return ERR_BAD_DESCRIPTOR;
    }
    let slice = core::slice::from_raw_parts(in_buf, in_len);
    match decode_descriptor(slice) {
        Ok((fields, name_slice)) => {
            *out_fields = fields;
            *out_name_ptr = name_slice.as_ptr();
            *out_name_len = name_slice.len();
            ERR_NONE
        }
        Err(e) => e,
    }
}

#[no_mangle]
pub extern "C" fn yas_m4_validate_access_region(
    left: i32,
    top: i32,
    width: i32,
    height: i32,
    buf_width: i32,
    buf_height: i32,
) -> bool {
    validate_access_region(left, top, width, height, buf_width, buf_height)
}

#[no_mangle]
pub extern "C" fn yas_m4_is_protected_content(usage: u64) -> u64 {
    is_protected_content(usage)
}

#[no_mangle]
pub extern "C" fn yas_m4_is_ubwc_format(format: i32) -> bool {
    is_ubwc_format(format)
}

#[no_mangle]
pub extern "C" fn yas_m4_is_ubwc_supported_format(format: i32) -> bool {
    is_ubwc_supported_format(format)
}

#[no_mangle]
pub extern "C" fn yas_m4_is_ubwc_from_priv_flags(priv_flags: i32) -> bool {
    is_ubwc_from_priv_flags(priv_flags)
}

#[no_mangle]
pub extern "C" fn yas_m4_classify_ubwc(
    format: i32,
    usage: u64,
    gpu_supports_ubwc: bool,
    ubwcp_enabled: bool,
) -> bool {
    classify_ubwc(format, usage, gpu_supports_ubwc, ubwcp_enabled)
}

#[no_mangle]
pub extern "C" fn yas_m4_classify_color_space(
    color_primaries: i32,
    range: i32,
    fallback_csc: i32,
) -> i32 {
    classify_color_space(color_primaries, range, fallback_csc)
}

#[no_mangle]
pub unsafe extern "C" fn yas_m4_resolve_custom_dimensions(
    width: i32,
    height: i32,
    has_crop: bool,
    crop_right: i32,
    crop_bottom: i32,
    interlaced: bool,
    format: i32,
    out_stride: *mut i32,
    out_height: *mut i32,
    out_field_height: *mut i32,
) -> u8 {
    let (status, s, h, fh) = resolve_custom_dimensions(
        width,
        height,
        has_crop,
        crop_right,
        crop_bottom,
        interlaced,
        format,
    );
    if !out_stride.is_null() {
        *out_stride = s;
    }
    if !out_height.is_null() {
        *out_height = h;
    }
    if !out_field_height.is_null() {
        *out_field_height = fh;
    }
    status
}

#[no_mangle]
pub unsafe extern "C" fn yas_m4_compute_yuv_plane_layout(
    format: i32,
    aligned_w: u32,
    aligned_h: u32,
    interlaced: bool,
    out: *mut YasYuvPlaneMath,
) -> bool {
    if out.is_null() {
        return false;
    }
    match compute_yuv_plane_layout(format, aligned_w, aligned_h, interlaced) {
        Some(m) => {
            *out = m;
            true
        }
        None => false,
    }
}

#[no_mangle]
pub unsafe extern "C" fn yas_m4_copy_plane_layouts(
    src: *const YasPlaneLayoutInfo,
    dst: *mut YasPlaneLayoutInfo,
    count: usize,
    total_size: u32,
) -> bool {
    if count == 0 {
        return true;
    }
    if src.is_null() || dst.is_null() {
        return false;
    }
    let s = core::slice::from_raw_parts(src, count);
    let d = core::slice::from_raw_parts_mut(dst, count);
    copy_plane_layouts(s, d, total_size)
}

#[no_mangle]
pub unsafe extern "C" fn yas_m4_pack_ycbcr_entry(
    y: *mut c_void,
    cb: *mut c_void,
    cr: *mut c_void,
    y_stride: u32,
    c_stride: u32,
    chroma_step: u32,
    dst: *mut YasYCbCrLayout,
) {
    if dst.is_null() {
        return;
    }
    *dst = YasYCbCrLayout {
        y,
        cb,
        cr,
        y_stride,
        c_stride,
        chroma_step,
    };
}

#[no_mangle]
pub extern "C" fn yas_m4_validate_multiview_mask(view_mask: u32) -> bool {
    validate_multiview_mask(view_mask)
}

#[no_mangle]
pub extern "C" fn yas_m4_map_ext2_error(snap_error: i32) -> i32 {
    map_ext2_error(snap_error)
}

// ============================================================================
// Host Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_crc32c_known_vector() {
        // Standard RFC 3720 / Castagnoli check value for "123456789"
        assert_eq!(crc32c_hw(0, b"123456789"), 0xE306_9283);
        assert_eq!(crc32c_hw(0, b""), 0);
    }

    #[test]
    fn test_metadata_namespace_dispatch() {
        assert_eq!(
            classify_metadata_ns(b"android.hardware.graphics.common.StandardMetadataType"),
            META_NS_STANDARD
        );
        assert_eq!(classify_metadata_ns(b"QTI"), META_NS_VENDOR_QTI);
        assert_eq!(classify_metadata_ns(b"qti"), META_NS_UNKNOWN);
        assert_eq!(classify_metadata_ns(b""), META_NS_UNKNOWN);
        // Same length (53) as StandardMetadataType, single byte flipped
        assert_eq!(
            classify_metadata_ns(b"android.hardware.graphics.common.StandardMetadataTypX"),
            META_NS_UNKNOWN
        );
        unsafe {
            assert!(!yas_m4_is_supported_metadata_ns(ptr::null(), 3));
            assert!(yas_m4_is_supported_metadata_ns(b"QTI".as_ptr(), 3));
        }
    }

    #[test]
    fn test_descriptor_info_validation() {
        assert!(validate_descriptor_info(1920, 1080, 1, HAL_PIXEL_FORMAT_RGBA_8888, 4));
        // bpp <= 0 normalized to 1
        assert!(validate_descriptor_info(1920, 1080, 1, HAL_PIXEL_FORMAT_NV12_ENCODEABLE, -1));
        assert!(!validate_descriptor_info(0, 1080, 1, HAL_PIXEL_FORMAT_RGBA_8888, 4));
        assert!(!validate_descriptor_info(1920, 0, 1, HAL_PIXEL_FORMAT_RGBA_8888, 4));
        assert!(!validate_descriptor_info(1920, 1080, 0, HAL_PIXEL_FORMAT_RGBA_8888, 4));
        assert!(!validate_descriptor_info(1920, 1080, 1, 0, 4));
        assert!(!validate_descriptor_info(1920, 1080, 1, -1, 4));
        // Overflow: 0x4000_0000 * 4 == 0x1_0000_0000 > u32::MAX
        assert!(!validate_descriptor_info(0x4000_0000, 2, 1, HAL_PIXEL_FORMAT_RGBA_8888, 4));
        // Overflow in row_bytes * height
        assert!(!validate_descriptor_info(0x10000, 0x10000, 1, HAL_PIXEL_FORMAT_RGBA_8888, 1));
    }

    #[test]
    fn test_descriptor_encode_decode_roundtrip_and_bounds() {
        let fields = YasDescriptorFields {
            width: 1220,
            height: 2712,
            layer_count: 1,
            format: HAL_PIXEL_FORMAT_RGBA_8888 as u32,
            usage: BUFFER_USAGE_GPU_TEXTURE | BUFFER_USAGE_COMPOSER_CLIENT_TARGET,
            reserved_size: 4096,
        };
        let long_name = b"SurfaceView[com.yasvara.onyx.display.test/MainActivity]#0-long-neon-path";
        let sz = descriptor_encoded_size(long_name.len()).unwrap();
        assert_eq!(sz, 50 + long_name.len());

        let mut buf = [0xAAu8; 256];
        assert!(encode_descriptor(&fields, long_name, &mut buf[..sz]));
        // Verify trailing 6 padding bytes are zeroed (exact QtiMapper4.h ABI)
        assert_eq!(&buf[sz - 6..sz], &[0u8; 6]);

        let (dec_fields, dec_name) = decode_descriptor(&buf[..sz]).unwrap();
        assert_eq!(dec_fields, fields);
        assert_eq!(dec_name, long_name);

        // Truncated buffer rejected
        assert_eq!(decode_descriptor(&buf[..sz - 1]), Err(ERR_BAD_DESCRIPTOR));
        // Bad magic rejected
        let mut bad_magic = buf;
        bad_magic[0] ^= 0xFF;
        assert_eq!(decode_descriptor(&bad_magic[..sz]), Err(ERR_BAD_DESCRIPTOR));
        // Forged huge name_size overflow rejected
        let mut bad_name_len = buf;
        bad_name_len[4..12].copy_from_slice(&u64::MAX.to_ne_bytes());
        assert_eq!(decode_descriptor(&bad_name_len[..sz]), Err(ERR_BAD_DESCRIPTOR));
    }

    #[test]
    fn test_access_region_and_protected_content() {
        assert!(validate_access_region(0, 0, 1920, 1080, 1920, 1080));
        assert!(!validate_access_region(-1, 0, 100, 100, 1920, 1080));
        assert!(!validate_access_region(0, 0, 1921, 1080, 1920, 1080));

        assert_eq!(is_protected_content(GRALLOC_USAGE_PROTECTED), 1);
        assert_eq!(
            is_protected_content(GRALLOC_USAGE_PROTECTED | GRALLOC_USAGE_SW_READ_MASK),
            0
        );
        assert_eq!(
            is_protected_content(GRALLOC_USAGE_PROTECTED | GRALLOC_USAGE_SW_WRITE_MASK),
            0
        );
        assert_eq!(is_protected_content(BUFFER_USAGE_GPU_TEXTURE), 0);
    }

    #[test]
    fn test_ubwc_classification() {
        // Explicit UBWC formats always true
        assert!(is_ubwc_format(HAL_PIXEL_FORMAT_YCBCR_420_SP_VENUS_UBWC));
        assert!(is_ubwc_format(HAL_PIXEL_FORMAT_YCBCR_420_TP10_UBWC));
        assert!(is_ubwc_format(HAL_PIXEL_FORMAT_NV12_UBWC_FLEX_4_BATCH));
        assert!(!is_ubwc_format(HAL_PIXEL_FORMAT_RGBA_8888));

        // RGBA_8888 + UBWC usage + GPU support + no CPU access -> UBWC
        assert!(classify_ubwc(
            HAL_PIXEL_FORMAT_RGBA_8888,
            GRALLOC_USAGE_PRIVATE_ALLOC_UBWC | BUFFER_USAGE_GPU_TEXTURE,
            true,
            false
        ));
        // GPU does not support UBWC -> false
        assert!(!classify_ubwc(
            HAL_PIXEL_FORMAT_RGBA_8888,
            GRALLOC_USAGE_PRIVATE_ALLOC_UBWC | BUFFER_USAGE_GPU_TEXTURE,
            false,
            false
        ));
        // CPU access disables UBWC (unless ubwcp_enabled)
        assert!(!classify_ubwc(
            HAL_PIXEL_FORMAT_RGBA_8888,
            GRALLOC_USAGE_PRIVATE_ALLOC_UBWC | 0x2,
            true,
            false
        ));
        assert!(classify_ubwc(
            HAL_PIXEL_FORMAT_RGBA_8888,
            GRALLOC_USAGE_PRIVATE_ALLOC_UBWC | 0x2,
            true,
            true
        ));
        // Depth/stencil tile-rendered without CPU access -> true
        assert!(classify_ubwc(HAL_PIXEL_FORMAT_DEPTH_24_STENCIL_8, 0, true, false));
        // Priv flags
        assert!(is_ubwc_from_priv_flags(PRIV_FLAGS_UBWC_ALIGNED));
        assert!(is_ubwc_from_priv_flags(PRIV_FLAGS_UBWC_ALIGNED_PI));
        assert!(!is_ubwc_from_priv_flags(0));
    }

    #[test]
    fn test_color_space_classification() {
        assert_eq!(classify_color_space(COLOR_PRIMARIES_BT709_5, 0, -1), HAL_CSC_ITU_R_709);
        assert_eq!(classify_color_space(COLOR_PRIMARIES_BT709_5, 1, -1), HAL_CSC_ITU_R_709_FR);
        assert_eq!(classify_color_space(COLOR_PRIMARIES_BT601_6_525, 0, -1), HAL_CSC_ITU_R_601);
        assert_eq!(classify_color_space(COLOR_PRIMARIES_BT601_6_625, 1, -1), HAL_CSC_ITU_R_601_FR);
        assert_eq!(classify_color_space(COLOR_PRIMARIES_BT2020, 0, -1), HAL_CSC_ITU_R_2020);
        assert_eq!(classify_color_space(COLOR_PRIMARIES_BT2020, 1, -1), HAL_CSC_ITU_R_2020_FR);
        assert_eq!(classify_color_space(99, 0, 42), 42);
    }

    #[test]
    fn test_custom_dimensions_resolution() {
        assert_eq!(
            resolve_custom_dimensions(1920, 1080, true, 1280, 720, false, HAL_PIXEL_FORMAT_RGBA_8888),
            (CUSTOM_DIM_RESOLVED, 1280, 720, 0)
        );
        assert_eq!(
            resolve_custom_dimensions(
                1920,
                1081,
                false,
                0,
                0,
                true,
                HAL_PIXEL_FORMAT_YCBCR_420_SP_VENUS_UBWC
            ),
            (CUSTOM_DIM_NEEDS_INTERLACED_UBWC_ALIGN, 1920, 1081, 541)
        );
        assert_eq!(
            resolve_custom_dimensions(1920, 1080, false, 0, 0, false, HAL_PIXEL_FORMAT_RGBA_8888),
            (CUSTOM_DIM_RESOLVED, 1920, 1080, 0)
        );
    }

    #[test]
    fn test_yuv_plane_layout_math() {
        // NV12 1920x1080 progressive
        let nv12 = compute_yuv_plane_layout(HAL_PIXEL_FORMAT_NV12_ENCODEABLE, 1920, 1080, false)
            .unwrap();
        assert_eq!(nv12.y_offset, 0);
        assert_eq!(nv12.y_stride, 1920);
        assert_eq!(nv12.cb_offset, 1920 * 1080);
        assert_eq!(nv12.cr_offset, 1920 * 1080 + 1);
        assert_eq!(nv12.c_stride, 1920);
        assert_eq!(nv12.chroma_step, 2);
        assert_eq!(nv12.total_size, 1920 * 1080 + 1920 * 540);

        // NV21 swaps Cb/Cr offset
        let nv21 =
            compute_yuv_plane_layout(HAL_PIXEL_FORMAT_YCRCB_420_SP, 640, 480, false).unwrap();
        assert_eq!(nv21.cr_offset, 640 * 480);
        assert_eq!(nv21.cb_offset, 640 * 480 + 1);

        // YV12 16-byte chroma stride alignment
        let yv12 = compute_yuv_plane_layout(HAL_PIXEL_FORMAT_YV12, 100, 64, false).unwrap();
        assert_eq!(yv12.y_stride, 112); // align_up(100, 16)
        assert_eq!(yv12.c_stride, 64); // align_up(56, 16)
        assert_eq!(yv12.chroma_step, 1);

        // P010 16-bit container
        let p010 =
            compute_yuv_plane_layout(HAL_PIXEL_FORMAT_YCBCR_420_P010, 1920, 1080, false).unwrap();
        assert_eq!(p010.y_stride, 3840);
        assert_eq!(p010.chroma_step, 4);
        assert_eq!(p010.cr_offset, p010.cb_offset + 2);

        // Overflow / zero guards
        assert!(compute_yuv_plane_layout(HAL_PIXEL_FORMAT_NV12_ENCODEABLE, 0, 1080, false).is_none());
        assert!(
            compute_yuv_plane_layout(HAL_PIXEL_FORMAT_YCBCR_420_P010, u32::MAX, 2, false).is_none()
        );
    }

    #[test]
    fn test_plane_layout_neon_copy_and_validation() {
        let src = [
            YasPlaneLayoutInfo {
                component: 1,
                h_subsampling: 1,
                v_subsampling: 1,
                offset: 0,
                pixel_increment: 1,
                stride: 1920,
                stride_bytes: 1920,
                scanlines: 1080,
                size: 1920 * 1080,
            },
            YasPlaneLayoutInfo {
                component: 6,
                h_subsampling: 2,
                v_subsampling: 2,
                offset: 1920 * 1080,
                pixel_increment: 2,
                stride: 1920,
                stride_bytes: 1920,
                scanlines: 540,
                size: 1920 * 540,
            },
        ];
        let mut dst = [YasPlaneLayoutInfo::default(); 2];
        let total = 1920 * 1080 + 1920 * 540;
        assert!(copy_plane_layouts(&src, &mut dst, total));
        assert_eq!(src, dst);

        // Out-of-bounds plane rejected
        assert!(!copy_plane_layouts(&src, &mut dst, total - 1));
    }

    #[test]
    fn test_multiview_mask_and_ext2_error() {
        assert!(validate_multiview_mask(0x1));
        assert!(validate_multiview_mask(0xF));
        assert!(!validate_multiview_mask(0));
        assert!(!validate_multiview_mask(0x10));
        assert_eq!(map_ext2_error(0), ERR_NONE);
        assert_eq!(map_ext2_error(2), ERR_BAD_BUFFER);
        assert_eq!(map_ext2_error(99), ERR_UNSUPPORTED);
    }
}
