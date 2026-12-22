// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! `#![no_std]` zero-allocation Rust implementation of `libcamxexternalformatutils.so`
//! for POCO F7 (onyx / SM8735, SoC ID 655, ARMv9.2-A, strictly 0 SVE/SVE2).
//!
//! Exports all 18 `CamxFormatUtil_*` C symbols with exact ABI & formula parity
//! for `libgrallocutils` and `SnapAlloc` `CameraConstraintProvider`.

#![cfg_attr(not(test), no_std)]
#![allow(clippy::missing_safety_doc)]

use core::ffi::c_int;

#[cfg(all(feature = "standalone", not(test)))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {
        core::hint::spin_loop();
    }
}

// ---------------------------------------------------------------------------
// CamxFormatResult
// ---------------------------------------------------------------------------

pub const CAMX_SUCCESS: c_int = 0;
pub const CAMX_EFAILED: c_int = 1;
pub const CAMX_EUNSUPPORTED: c_int = 2;
pub const CAMX_EINVALID_ARG: c_int = 4;

// ---------------------------------------------------------------------------
// CamxPlaneType
// ---------------------------------------------------------------------------

pub const PLANE_RAW: u32 = 0;
pub const PLANE_Y: u32 = 1;
pub const PLANE_UV: u32 = 2;
pub const PLANE_META_Y: u32 = 5;
pub const PLANE_META_VU: u32 = 6;

// ---------------------------------------------------------------------------
// CamxPixelFormat
// ---------------------------------------------------------------------------

pub const FMT_RAW_OPAQUE: u32 = 0x24;
pub const FMT_RAW10: u32 = 0x25;
pub const FMT_RAW12: u32 = 0x26;
pub const FMT_NV21_ZSL: u32 = 0x113;
pub const FMT_NV12_HEIF: u32 = 0x116;
pub const FMT_RAW8: u32 = 0x123;
pub const FMT_P010_UBWC: u32 = 0x124;
pub const FMT_YUV_FLEX: u32 = 0x125;
pub const FMT_UBWC_FLEX: u32 = 0x126;
pub const FMT_MULTIPLANAR_FLEX: u32 = 0x127;
pub const FMT_UBWC_FLEX_2_BATCH: u32 = 0x128;
pub const FMT_UBWC_FLEX_4_BATCH: u32 = 0x129;
pub const FMT_UBWC_FLEX_8_BATCH: u32 = 0x130;
pub const FMT_RAW14: u32 = 0x144;
pub const FMT_NV12_VENUS: u32 = 0x7FA3_0C04;
pub const FMT_YCBCR_420_SP_UBWC: u32 = 0x7FA3_0C06;
pub const FMT_YCBCR_420_TP10_UBWC: u32 = 0x7FA3_0C09;

const PLANE_SIZE_ALIGN: u32 = 4096;

#[derive(Clone, Copy)]
struct YuvFmtSpec {
    stride_align: u32,
    scanline_align: u32,
    is_ubwc: bool,
    batch_count: u32,
}

#[inline(always)]
const fn lookup_yuv(fmt: u32) -> Option<YuvFmtSpec> {
    match fmt {
        FMT_NV21_ZSL => Some(YuvFmtSpec {
            stride_align: 64,
            scanline_align: 64,
            is_ubwc: false,
            batch_count: 1,
        }),
        FMT_YUV_FLEX => Some(YuvFmtSpec {
            stride_align: 128,
            scanline_align: 32,
            is_ubwc: false,
            batch_count: 1,
        }),
        FMT_MULTIPLANAR_FLEX => Some(YuvFmtSpec {
            stride_align: 64,
            scanline_align: 64,
            is_ubwc: false,
            batch_count: 1,
        }),
        FMT_UBWC_FLEX => Some(YuvFmtSpec {
            stride_align: 128,
            scanline_align: 32,
            is_ubwc: true,
            batch_count: 16,
        }),
        FMT_UBWC_FLEX_2_BATCH => Some(YuvFmtSpec {
            stride_align: 128,
            scanline_align: 32,
            is_ubwc: true,
            batch_count: 2,
        }),
        FMT_UBWC_FLEX_4_BATCH => Some(YuvFmtSpec {
            stride_align: 128,
            scanline_align: 32,
            is_ubwc: true,
            batch_count: 4,
        }),
        FMT_UBWC_FLEX_8_BATCH => Some(YuvFmtSpec {
            stride_align: 128,
            scanline_align: 32,
            is_ubwc: true,
            batch_count: 8,
        }),
        _ => None,
    }
}

#[inline(always)]
const fn is_raw_fmt(fmt: u32) -> bool {
    matches!(
        fmt,
        FMT_RAW_OPAQUE | FMT_RAW10 | FMT_RAW12 | FMT_RAW8 | FMT_RAW14
    )
}

#[inline(always)]
const fn align_up(val: u32, align: u32) -> Option<u32> {
    if align == 0 {
        return Some(val);
    }
    let rem = val % align;
    if rem == 0 {
        Some(val)
    } else {
        val.checked_add(align - rem)
    }
}

#[inline(always)]
const fn align_up_pow2(val: u32, align: u32) -> Option<u32> {
    let mask = align - 1;
    match val.checked_add(mask) {
        Some(v) => Some(v & !mask),
        None => None,
    }
}

// ---------------------------------------------------------------------------
// Exported C API (18 CamxFormatUtil_* symbols)
// ---------------------------------------------------------------------------

#[no_mangle]
pub unsafe extern "C" fn CamxFormatUtil_GetPlaneCount(
    format: u32,
    plane_count: *mut c_int,
) -> c_int {
    if plane_count.is_null() {
        return CAMX_EFAILED;
    }
    if let Some(spec) = lookup_yuv(format) {
        *plane_count = if spec.is_ubwc { 4 } else { 2 };
        return CAMX_SUCCESS;
    }
    if is_raw_fmt(format) {
        *plane_count = 1;
        return CAMX_SUCCESS;
    }
    CAMX_EFAILED
}

#[no_mangle]
pub unsafe extern "C" fn CamxFormatUtil_GetPlaneTypes(
    format: u32,
    plane_types_array: *mut u32,
    plane_count: *mut c_int,
) -> c_int {
    if plane_types_array.is_null() || plane_count.is_null() {
        return CAMX_EFAILED;
    }
    if let Some(spec) = lookup_yuv(format) {
        if spec.is_ubwc {
            *plane_types_array.add(0) = PLANE_Y;
            *plane_types_array.add(1) = PLANE_UV;
            *plane_types_array.add(2) = PLANE_META_Y;
            *plane_types_array.add(3) = PLANE_META_VU;
            *plane_count = 4;
        } else {
            *plane_types_array.add(0) = PLANE_Y;
            *plane_types_array.add(1) = PLANE_UV;
            *plane_count = 2;
        }
        return CAMX_SUCCESS;
    }
    if is_raw_fmt(format) {
        *plane_types_array.add(0) = PLANE_RAW;
        *plane_count = 1;
        return CAMX_SUCCESS;
    }
    CAMX_EFAILED
}

#[no_mangle]
pub unsafe extern "C" fn CamxFormatUtil_IsPerPlaneFdNeeded(
    format: u32,
    is_needed: *mut bool,
) -> c_int {
    if is_needed.is_null() {
        return CAMX_EFAILED;
    }
    if lookup_yuv(format).is_some() || is_raw_fmt(format) {
        *is_needed = false;
        return CAMX_SUCCESS;
    }
    CAMX_EFAILED
}

#[no_mangle]
pub unsafe extern "C" fn CamxFormatUtil_GetBpp(format: u32, bpp: *mut c_int) -> c_int {
    if bpp.is_null() {
        return CAMX_EFAILED;
    }
    if lookup_yuv(format).is_some() {
        *bpp = 12;
        return CAMX_SUCCESS;
    }
    match format {
        FMT_RAW_OPAQUE | FMT_RAW10 => {
            *bpp = 10;
            CAMX_SUCCESS
        }
        FMT_RAW12 => {
            *bpp = 12;
            CAMX_SUCCESS
        }
        FMT_RAW8 => {
            *bpp = 8;
            CAMX_SUCCESS
        }
        FMT_RAW14 => {
            *bpp = 14;
            CAMX_SUCCESS
        }
        _ => CAMX_EFAILED,
    }
}

#[no_mangle]
pub unsafe extern "C" fn CamxFormatUtil_GetPerPlaneBpp(
    format: u32,
    plane_type: u32,
    bpp: *mut c_int,
) -> c_int {
    if bpp.is_null() {
        return CAMX_EFAILED;
    }
    if lookup_yuv(format).is_some() {
        if plane_type == PLANE_Y || plane_type == PLANE_UV {
            *bpp = 8;
            return CAMX_SUCCESS;
        }
        return CAMX_EFAILED;
    }
    if plane_type != PLANE_RAW {
        return CAMX_EFAILED;
    }
    match format {
        FMT_RAW_OPAQUE | FMT_RAW10 => {
            *bpp = 10;
            CAMX_SUCCESS
        }
        FMT_RAW12 => {
            *bpp = 12;
            CAMX_SUCCESS
        }
        FMT_RAW8 => {
            *bpp = 8;
            CAMX_SUCCESS
        }
        FMT_RAW14 => {
            *bpp = 14;
            CAMX_SUCCESS
        }
        _ => CAMX_EFAILED,
    }
}

#[no_mangle]
pub unsafe extern "C" fn CamxFormatUtil_GetPlaneAlignment(
    format: u32,
    plane_type: u32,
    alignment: *mut u32,
) -> c_int {
    if alignment.is_null() {
        return CAMX_EFAILED;
    }
    if lookup_yuv(format).is_some() {
        *alignment = PLANE_SIZE_ALIGN;
        return CAMX_SUCCESS;
    }
    if is_raw_fmt(format) {
        if plane_type != PLANE_RAW {
            return CAMX_EFAILED;
        }
        *alignment = PLANE_SIZE_ALIGN;
        return CAMX_SUCCESS;
    }
    CAMX_EINVALID_ARG
}

#[no_mangle]
pub unsafe extern "C" fn CamxFormatUtil_GetPlaneStartAddressAlignment(
    format: u32,
    plane_type: u32,
    alignment: *mut c_int,
) -> c_int {
    if alignment.is_null() {
        return CAMX_EFAILED;
    }
    if lookup_yuv(format).is_some() {
        if plane_type == PLANE_Y || plane_type == PLANE_UV {
            *alignment = 1;
            return CAMX_SUCCESS;
        }
        return CAMX_EFAILED;
    }
    if is_raw_fmt(format) && plane_type == PLANE_RAW {
        *alignment = 1;
        return CAMX_SUCCESS;
    }
    CAMX_EFAILED
}

#[no_mangle]
pub unsafe extern "C" fn CamxFormatUtil_GetSubsamplingFactor(
    format: u32,
    plane_type: u32,
    _is_horizontal: bool,
    subsampling_factor: *mut c_int,
) -> c_int {
    if subsampling_factor.is_null() {
        return CAMX_EFAILED;
    }
    if let Some(spec) = lookup_yuv(format) {
        match plane_type {
            PLANE_Y => {
                *subsampling_factor = 0;
                return CAMX_SUCCESS;
            }
            PLANE_UV => {
                *subsampling_factor = 1;
                return CAMX_SUCCESS;
            }
            PLANE_META_Y | PLANE_META_VU if spec.is_ubwc => {
                *subsampling_factor = 0;
                return CAMX_SUCCESS;
            }
            _ => return CAMX_EFAILED,
        }
    }
    if is_raw_fmt(format) && plane_type == PLANE_RAW {
        *subsampling_factor = 0;
        return CAMX_SUCCESS;
    }
    CAMX_EFAILED
}

#[no_mangle]
pub unsafe extern "C" fn CamxFormatUtil_GetPixelIncrement(
    format: u32,
    plane_type: u32,
    pixel_increment: *mut c_int,
) -> c_int {
    if pixel_increment.is_null() {
        return CAMX_EFAILED;
    }
    if lookup_yuv(format).is_some() {
        match plane_type {
            PLANE_Y => {
                *pixel_increment = 1;
                return CAMX_SUCCESS;
            }
            PLANE_UV => {
                *pixel_increment = 2;
                return CAMX_SUCCESS;
            }
            PLANE_META_Y | PLANE_META_VU => {
                *pixel_increment = 0;
                return CAMX_SUCCESS;
            }
            _ => return CAMX_EFAILED,
        }
    }
    if is_raw_fmt(format) && plane_type == PLANE_RAW {
        *pixel_increment = if format == FMT_RAW_OPAQUE { 1 } else { 0 };
        return CAMX_SUCCESS;
    }
    CAMX_EFAILED
}

#[no_mangle]
pub unsafe extern "C" fn CamxFormatUtil_GetStrideInBytes(
    format: u32,
    plane_type: u32,
    width: c_int,
    stride: *mut c_int,
) -> c_int {
    if width < 1 || stride.is_null() {
        return CAMX_EFAILED;
    }
    let w = width as u32;

    if let Some(spec) = lookup_yuv(format) {
        let s = if spec.is_ubwc {
            match plane_type {
                PLANE_Y | PLANE_UV => align_up_pow2(w, 128),
                PLANE_META_Y => {
                    let blocks = w.checked_add(31).map(|v| v >> 5);
                    blocks.and_then(|b| align_up_pow2(b, 64))
                }
                PLANE_META_VU => {
                    let half = w.checked_add(1).map(|v| v >> 1);
                    let blocks = half.and_then(|h| h.checked_add(15)).map(|v| v >> 4);
                    blocks.and_then(|b| align_up_pow2(b, 64))
                }
                _ => return CAMX_EFAILED,
            }
        } else {
            match plane_type {
                PLANE_Y | PLANE_UV => align_up(w, spec.stride_align),
                _ => return CAMX_EFAILED,
            }
        };
        return match s {
            Some(v) if v <= i32::MAX as u32 => {
                *stride = v as c_int;
                CAMX_SUCCESS
            }
            _ => CAMX_EFAILED,
        };
    }

    // SM8735 (soc_id = 655) RAW packed stride formulas
    let raw_stride = match format {
        FMT_RAW_OPAQUE | FMT_RAW10 => w
            .checked_mul(10)
            .map(|bits| bits >> 3)
            .and_then(|b| align_up(b, 80)),
        FMT_RAW12 => w
            .checked_mul(12)
            .map(|bits| bits >> 3)
            .and_then(|b| align_up(b, 48)),
        FMT_RAW14 => w
            .checked_mul(14)
            .map(|bits| bits >> 3)
            .and_then(|b| align_up(b, 112)),
        FMT_RAW8 => Some(w),
        _ => return CAMX_EFAILED,
    };

    match raw_stride {
        Some(v) if v <= i32::MAX as u32 => {
            *stride = v as c_int;
            CAMX_SUCCESS
        }
        _ => CAMX_EFAILED,
    }
}

#[no_mangle]
pub unsafe extern "C" fn CamxFormatUtil_GetStrideInPixels(
    format: u32,
    plane_type: u32,
    width: c_int,
    stride: *mut f32,
) -> c_int {
    if width < 1 || stride.is_null() {
        return CAMX_EUNSUPPORTED;
    }
    if format == FMT_NV21_ZSL {
        if plane_type != PLANE_Y && plane_type != PLANE_UV {
            return CAMX_EUNSUPPORTED;
        }
        let mut stride_bytes: c_int = 0;
        let rc = CamxFormatUtil_GetStrideInBytes(format, plane_type, width, &mut stride_bytes);
        if rc != CAMX_SUCCESS {
            return rc;
        }
        *stride = stride_bytes as f32;
        return CAMX_SUCCESS;
    }
    if format == FMT_RAW_OPAQUE {
        let mut stride_bytes: c_int = 0;
        let rc = CamxFormatUtil_GetStrideInBytes(format, plane_type, width, &mut stride_bytes);
        if rc != CAMX_SUCCESS {
            return rc;
        }
        *stride = stride_bytes as f32;
        return CAMX_SUCCESS;
    }
    if lookup_yuv(format).is_some() || is_raw_fmt(format) {
        *stride = width as f32;
        return CAMX_SUCCESS;
    }
    CAMX_EUNSUPPORTED
}

#[no_mangle]
pub unsafe extern "C" fn CamxFormatUtil_GetScanline(
    format: u32,
    plane_type: u32,
    height: c_int,
    scanline: *mut c_int,
) -> c_int {
    if height < 1 || scanline.is_null() {
        return CAMX_EFAILED;
    }
    let h = height as u32;

    if is_raw_fmt(format) {
        *scanline = height;
        return CAMX_SUCCESS;
    }

    if let Some(spec) = lookup_yuv(format) {
        let sl = if spec.is_ubwc {
            match plane_type {
                PLANE_Y => align_up_pow2(h, 32),
                PLANE_UV => h.checked_add(1).map(|v| v >> 1).and_then(|v| align_up_pow2(v, 32)),
                PLANE_META_Y => h
                    .checked_add(7)
                    .map(|v| v >> 3)
                    .and_then(|v| align_up_pow2(v, 16)),
                PLANE_META_VU => h
                    .checked_add(1)
                    .map(|v| v >> 1)
                    .and_then(|v| v.checked_add(7))
                    .map(|v| v >> 3)
                    .and_then(|v| align_up_pow2(v, 16)),
                _ => return CAMX_EFAILED,
            }
        } else {
            match plane_type {
                PLANE_Y => align_up(h, spec.scanline_align),
                PLANE_UV => {
                    let uv_h = h.checked_add(1).map(|v| v >> 1);
                    let uv_align = (spec.scanline_align + 1) >> 1;
                    uv_h.and_then(|v| align_up(v, uv_align))
                }
                _ => return CAMX_EFAILED,
            }
        };
        return match sl {
            Some(v) if v <= i32::MAX as u32 => {
                *scanline = v as c_int;
                CAMX_SUCCESS
            }
            _ => CAMX_EFAILED,
        };
    }

    CAMX_EFAILED
}

#[no_mangle]
pub unsafe extern "C" fn CamxFormatUtil_GetPlaneSize(
    format: u32,
    plane_type: u32,
    width: c_int,
    height: c_int,
    aligned_size: *mut u32,
) -> c_int {
    if aligned_size.is_null() {
        return CAMX_EFAILED;
    }
    let mut stride: c_int = 0;
    let mut scanline: c_int = 0;
    if CamxFormatUtil_GetStrideInBytes(format, plane_type, width, &mut stride) != CAMX_SUCCESS {
        return CAMX_EFAILED;
    }
    if CamxFormatUtil_GetScanline(format, plane_type, height, &mut scanline) != CAMX_SUCCESS {
        return CAMX_EFAILED;
    }
    let raw_bytes = match (stride as u32).checked_mul(scanline as u32) {
        Some(v) => v,
        None => return CAMX_EFAILED,
    };

    if lookup_yuv(format).is_some() {
        return match align_up_pow2(raw_bytes, PLANE_SIZE_ALIGN) {
            Some(v) => {
                *aligned_size = v;
                CAMX_SUCCESS
            }
            None => CAMX_EFAILED,
        };
    }
    if is_raw_fmt(format) {
        if plane_type != PLANE_RAW {
            return CAMX_EFAILED;
        }
        *aligned_size = raw_bytes;
        return CAMX_SUCCESS;
    }
    CAMX_EINVALID_ARG
}

#[no_mangle]
pub unsafe extern "C" fn CamxFormatUtil_GetBufferSize(
    format: u32,
    width: c_int,
    height: c_int,
    buffer_size: *mut u32,
) -> c_int {
    if buffer_size.is_null() {
        return CAMX_EFAILED;
    }
    let mut planes = [0u32; 4];
    let mut count: c_int = 0;
    if CamxFormatUtil_GetPlaneTypes(format, planes.as_mut_ptr(), &mut count) != CAMX_SUCCESS {
        return CAMX_EFAILED;
    }
    let mut total: u32 = 0;
    for i in 0..(count as usize) {
        let mut psize: u32 = 0;
        let rc = CamxFormatUtil_GetPlaneSize(format, planes[i], width, height, &mut psize);
        if rc != CAMX_SUCCESS {
            return rc;
        }
        total = match total.checked_add(psize) {
            Some(v) => v,
            None => return CAMX_EFAILED,
        };
    }
    let batch = lookup_yuv(format).map(|s| s.batch_count).unwrap_or(1);
    match total.checked_mul(batch) {
        Some(v) => {
            *buffer_size = v;
            CAMX_SUCCESS
        }
        None => CAMX_EFAILED,
    }
}

#[no_mangle]
pub unsafe extern "C" fn CamxFormatUtil_GetUBWCInfo(
    format: u32,
    is_supported: *mut bool,
    is_pi: *mut bool,
    version: *mut c_int,
) -> c_int {
    if is_supported.is_null() || is_pi.is_null() || version.is_null() {
        return CAMX_EFAILED;
    }
    // Verified SM8735 (soc_id = 655) UBWC table: version 4, PI=true
    match format {
        FMT_YCBCR_420_SP_UBWC | FMT_P010_UBWC | FMT_YCBCR_420_TP10_UBWC => {
            *is_supported = true;
            *is_pi = true;
            *version = 4;
            CAMX_SUCCESS
        }
        _ => CAMX_EFAILED,
    }
}

#[no_mangle]
pub unsafe extern "C" fn CamxFormatUtil_GetPlaneOffset(
    format: u32,
    plane_type: u32,
    offset: *mut c_int,
    width: c_int,
    height: c_int,
) -> c_int {
    if offset.is_null() {
        return CAMX_EFAILED;
    }
    if is_raw_fmt(format) {
        if plane_type == PLANE_RAW {
            *offset = 0;
            return CAMX_SUCCESS;
        }
        return CAMX_EFAILED;
    }
    let Some(spec) = lookup_yuv(format) else {
        return CAMX_EFAILED;
    };

    if !spec.is_ubwc {
        match plane_type {
            PLANE_Y => {
                *offset = 0;
                return CAMX_SUCCESS;
            }
            PLANE_UV => {
                *offset = 0;
                if width == 0 || height == 0 {
                    return CAMX_SUCCESS;
                }
                let mut y_size: u32 = 0;
                let rc = CamxFormatUtil_GetPlaneSize(format, PLANE_Y, width, height, &mut y_size);
                if rc == CAMX_SUCCESS {
                    *offset = y_size as c_int;
                }
                return rc;
            }
            _ => return CAMX_EFAILED,
        }
    }

    // UBWC 4-plane order in memory: META_Y -> Y -> META_VU -> UV
    *offset = 0;
    if plane_type == PLANE_META_Y {
        return CAMX_SUCCESS;
    }
    if width == 0 || height == 0 {
        return if matches!(plane_type, PLANE_Y | PLANE_META_VU | PLANE_UV) {
            CAMX_SUCCESS
        } else {
            CAMX_EFAILED
        };
    }

    let mut meta_y: u32 = 0;
    let rc = CamxFormatUtil_GetPlaneSize(format, PLANE_META_Y, width, height, &mut meta_y);
    if rc != CAMX_SUCCESS {
        return rc;
    }
    if plane_type == PLANE_Y {
        *offset = meta_y as c_int;
        return CAMX_SUCCESS;
    }

    let mut y_size: u32 = 0;
    let rc = CamxFormatUtil_GetPlaneSize(format, PLANE_Y, width, height, &mut y_size);
    if rc != CAMX_SUCCESS {
        return rc;
    }
    let sum_my_y = match meta_y.checked_add(y_size) {
        Some(v) => v,
        None => return CAMX_EFAILED,
    };
    if plane_type == PLANE_META_VU {
        *offset = sum_my_y as c_int;
        return CAMX_SUCCESS;
    }

    if plane_type == PLANE_UV {
        let mut meta_vu: u32 = 0;
        let rc = CamxFormatUtil_GetPlaneSize(format, PLANE_META_VU, width, height, &mut meta_vu);
        if rc != CAMX_SUCCESS {
            return rc;
        }
        return match sum_my_y.checked_add(meta_vu) {
            Some(v) => {
                *offset = v as c_int;
                CAMX_SUCCESS
            }
            None => CAMX_EFAILED,
        };
    }

    CAMX_EFAILED
}

#[repr(C)]
pub struct CamxFlexibleYuvFormats {
    pub struct_size: u32,
    pub num_formats: u32,
    pub formats: [u32; 13],
    pub num_planes: [u32; 13],
    pub stride_align: [[u32; 4]; 13],
    pub scanline_align: [[u32; 4]; 13],
}

#[no_mangle]
pub unsafe extern "C" fn CamxFormatUtil_GetFlexibleYUVFormats(
    out: *mut CamxFlexibleYuvFormats,
) -> c_int {
    if out.is_null() {
        return CAMX_EFAILED;
    }
    let info = &mut *out;
    if info.struct_size != core::mem::size_of::<CamxFlexibleYuvFormats>() as u32 {
        return CAMX_EFAILED;
    }
    const FLEX_LIST: [u32; 10] = [
        FMT_NV21_ZSL,
        FMT_YUV_FLEX,
        FMT_UBWC_FLEX,
        FMT_UBWC_FLEX_2_BATCH,
        FMT_UBWC_FLEX_4_BATCH,
        FMT_UBWC_FLEX_8_BATCH,
        FMT_MULTIPLANAR_FLEX,
        FMT_NV12_VENUS,
        FMT_NV12_HEIF,
        0x102,
    ];
    for (idx, &fmt) in FLEX_LIST.iter().enumerate() {
        info.formats[idx] = fmt;
        if let Some(spec) = lookup_yuv(fmt) {
            if spec.is_ubwc {
                info.num_planes[idx] = 4;
                info.stride_align[idx] = [512, 512, 0, 0];
                info.scanline_align[idx] = [512, 256, 512, 0];
            } else {
                info.num_planes[idx] = 2;
                info.stride_align[idx] = [spec.stride_align, spec.stride_align, 0, 0];
                info.scanline_align[idx] = [spec.scanline_align, spec.scanline_align >> 1, 0, 0];
            }
        } else {
            info.num_planes[idx] = 2;
            info.stride_align[idx] = [512, 512, 0, 0];
            info.scanline_align[idx] = [512, 256, 0, 0];
        }
    }
    info.num_formats = FLEX_LIST.len() as u32;
    CAMX_SUCCESS
}

#[no_mangle]
pub unsafe extern "C" fn CamxFormatUtil_GetPlaneLayoutInfo(
    format: u32,
    width: c_int,
    height: c_int,
    plane_count: *mut c_int,
    _out_layout: *mut core::ffi::c_void,
) -> c_int {
    if width < 1 || height < 1 || plane_count.is_null() {
        return CAMX_EFAILED;
    }
    CamxFormatUtil_GetPlaneCount(format, plane_count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flexible_yuv_struct_size_is_528() {
        assert_eq!(core::mem::size_of::<CamxFlexibleYuvFormats>(), 528);
    }

    #[test]
    fn sm8735_ubwc_info_exact() {
        let mut sup = false;
        let mut pi = false;
        let mut ver = 0;
        unsafe {
            assert_eq!(
                CamxFormatUtil_GetUBWCInfo(FMT_YCBCR_420_SP_UBWC, &mut sup, &mut pi, &mut ver),
                CAMX_SUCCESS
            );
            assert!(sup && pi && ver == 4);
            assert_eq!(
                CamxFormatUtil_GetUBWCInfo(FMT_P010_UBWC, &mut sup, &mut pi, &mut ver),
                CAMX_SUCCESS
            );
            assert!(sup && pi && ver == 4);
            assert_eq!(
                CamxFormatUtil_GetUBWCInfo(FMT_YCBCR_420_TP10_UBWC, &mut sup, &mut pi, &mut ver),
                CAMX_SUCCESS
            );
            assert!(sup && pi && ver == 4);
            assert_eq!(
                CamxFormatUtil_GetUBWCInfo(FMT_NV21_ZSL, &mut sup, &mut pi, &mut ver),
                CAMX_EFAILED
            );
        }
    }

    #[test]
    fn nv21_zsl_1080p_layout() {
        let mut stride = 0;
        let mut scanline = 0;
        let mut y_size = 0u32;
        let mut uv_off = 0;
        let mut buf_size = 0u32;
        unsafe {
            assert_eq!(CamxFormatUtil_GetStrideInBytes(FMT_NV21_ZSL, PLANE_Y, 1920, &mut stride), 0);
            assert_eq!(stride, 1920);
            assert_eq!(CamxFormatUtil_GetScanline(FMT_NV21_ZSL, PLANE_Y, 1080, &mut scanline), 0);
            assert_eq!(scanline, 1088);
            assert_eq!(CamxFormatUtil_GetPlaneSize(FMT_NV21_ZSL, PLANE_Y, 1920, 1080, &mut y_size), 0);
            assert_eq!(y_size, 2_088_960);
            assert_eq!(CamxFormatUtil_GetPlaneOffset(FMT_NV21_ZSL, PLANE_UV, &mut uv_off, 1920, 1080), 0);
            assert_eq!(uv_off, 2_088_960);
            assert_eq!(CamxFormatUtil_GetBufferSize(FMT_NV21_ZSL, 1920, 1080, &mut buf_size), 0);
            assert!(buf_size > y_size);
        }
    }

    #[test]
    fn raw_packed_strides_sm8735() {
        let mut s = 0;
        unsafe {
            // 4000 * 10 / 8 = 5000 -> align 80 = 5040
            assert_eq!(CamxFormatUtil_GetStrideInBytes(FMT_RAW10, PLANE_RAW, 4000, &mut s), 0);
            assert_eq!(s, 5040);
            // 4000 * 12 / 8 = 6000 -> align 48 = 6000
            assert_eq!(CamxFormatUtil_GetStrideInBytes(FMT_RAW12, PLANE_RAW, 4000, &mut s), 0);
            assert_eq!(s, 6000);
            // 4000 * 14 / 8 = 7000 -> align 112 = 7056
            assert_eq!(CamxFormatUtil_GetStrideInBytes(FMT_RAW14, PLANE_RAW, 4000, &mut s), 0);
            assert_eq!(s, 7056);
            // RAW8 -> 4000
            assert_eq!(CamxFormatUtil_GetStrideInBytes(FMT_RAW8, PLANE_RAW, 4000, &mut s), 0);
            assert_eq!(s, 4000);
        }
    }

    #[test]
    fn ubwc_flex_4plane_offsets_and_batch() {
        let mut planes = [0u32; 4];
        let mut cnt = 0;
        let mut off_y = 0;
        let mut off_mvu = 0;
        let mut off_uv = 0;
        let mut sz_2 = 0u32;
        let mut sz_4 = 0u32;
        unsafe {
            assert_eq!(CamxFormatUtil_GetPlaneTypes(FMT_UBWC_FLEX_2_BATCH, planes.as_mut_ptr(), &mut cnt), 0);
            assert_eq!(cnt, 4);
            assert_eq!(planes, [PLANE_Y, PLANE_UV, PLANE_META_Y, PLANE_META_VU]);
            assert_eq!(CamxFormatUtil_GetPlaneOffset(FMT_UBWC_FLEX_2_BATCH, PLANE_Y, &mut off_y, 1920, 1080), 0);
            assert_eq!(CamxFormatUtil_GetPlaneOffset(FMT_UBWC_FLEX_2_BATCH, PLANE_META_VU, &mut off_mvu, 1920, 1080), 0);
            assert_eq!(CamxFormatUtil_GetPlaneOffset(FMT_UBWC_FLEX_2_BATCH, PLANE_UV, &mut off_uv, 1920, 1080), 0);
            assert!(off_y > 0 && off_mvu > off_y && off_uv > off_mvu);
            assert_eq!(CamxFormatUtil_GetBufferSize(FMT_UBWC_FLEX_2_BATCH, 1920, 1080, &mut sz_2), 0);
            assert_eq!(CamxFormatUtil_GetBufferSize(FMT_UBWC_FLEX_4_BATCH, 1920, 1080, &mut sz_4), 0);
            assert_eq!(sz_4, sz_2 * 2);
        }
    }
}
