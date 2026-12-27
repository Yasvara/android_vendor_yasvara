// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Pure `#![no_std]` clean-room core for Yasvara MIVI (`libmialgoengine`).
//! Provides:
//! - Exact 18-format pixel offset/stride/scanline/4KB-page layout math (`calcOffset`)
//! - IEEE-754 FP32 -> FP16 conversion (subnormal flush-to-zero, matching `MiaUtil::floatToHalf`)
//! - Zero-allocation union-find helpers for `PipelinePruner::pipelineNodePrune`
//! - 19.2 MHz Qualcomm XO QTimer tick-to-microsecond conversion

#![cfg_attr(all(not(test), target_os = "android"), no_std)]

#[cfg(all(not(test), target_os = "android"))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    #[cfg(target_arch = "aarch64")]
    unsafe {
        core::arch::asm!("brk #1", options(noreturn));
    }
    #[cfg(not(target_arch = "aarch64"))]
    loop {}
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MiaPaddingInfo {
    pub width_align: u32,
    pub height_align: u32,
    pub plane_align: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MiaLenOffsetInfo {
    pub num_planes: u32,
    pub stride: u32,
    pub scanline: u32,
    pub plane_len: [u32; 3],
    pub total_size: u32,
}

#[inline(always)]
const fn align_up_checked(val: u32, align: u32) -> Option<u32> {
    if align <= 1 {
        Some(val)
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
const fn align_page_checked(val: u32) -> Option<u32> {
    align_up_checked(val, 4096)
}

fn calc_offset_inner(
    format: u32,
    width: u32,
    height: u32,
    blob_size: u32,
    mut p: MiaPaddingInfo,
) -> Option<MiaLenOffsetInfo> {
    if p.width_align == 0 {
        p.width_align = 64;
    }
    if p.height_align == 0 {
        p.height_align = 64;
    }
    if p.plane_align == 0 {
        p.plane_align = 64;
    }

    let mut res = MiaLenOffsetInfo::default();

    match format {
        // Packed 6-byte RAW (0x0f)
        0x0f => {
            let stride = align_up_checked(width.checked_mul(6)?, 32)?;
            let len = stride.checked_mul(height)?;
            res.num_planes = 1;
            res.stride = stride;
            res.scanline = height;
            res.plane_len[0] = len;
            res.total_size = align_page_checked(len)?;
        }
        // YUV420 2-plane family (NV21, IMPLEMENTATION_DEFINED, YUV_420_888, 0x1000, 0x40000001)
        0x11 | 0x22 | 0x23 | 0x1000 | 0x4000_0001 => {
            if format == 0x4000_0001 {
                p.width_align = 128;
            }
            let stride = align_up_checked(width, p.width_align)?;
            let scanline = align_up_checked(height, p.height_align)?;
            let y_len = align_up_checked(stride.checked_mul(scanline)?, p.plane_align)?;
            let uv_scan = align_up_checked(height / 2, (p.height_align / 2).max(1))?;
            let uv_len = align_up_checked(stride.checked_mul(uv_scan)?, p.plane_align)?;
            res.num_planes = 2;
            res.stride = stride;
            res.scanline = scanline;
            res.plane_len[0] = y_len;
            res.plane_len[1] = uv_len;
            res.total_size = align_page_checked(y_len.checked_add(uv_len)?)?;
        }
        // RAW16 (0x20)
        0x20 => {
            let stride = align_up_checked(width.checked_mul(2)?, 32)?;
            let len = stride.checked_mul(height)?;
            res.num_planes = 1;
            res.stride = stride;
            res.scanline = height;
            res.plane_len[0] = len;
            res.total_size = align_page_checked(len)?;
        }
        // BLOB / JPEG (0x21)
        0x21 => {
            if blob_size == 0 {
                return None;
            }
            res.num_planes = 1;
            res.stride = blob_size;
            res.scanline = 1;
            res.plane_len[0] = blob_size;
            res.total_size = blob_size;
        }
        // RAW_OPAQUE (0x24)
        0x24 => {
            let stride = align_up_checked(width, p.width_align)?;
            let scanline = align_up_checked(height, p.height_align)?;
            let len = align_up_checked(stride.checked_mul(scanline)?, p.plane_align)?;
            res.num_planes = 1;
            res.stride = stride;
            res.scanline = scanline;
            res.plane_len[0] = len;
            res.total_size = align_page_checked(len)?;
        }
        // RAW10 (0x25): ceil(w*5/4 / 80) * 80
        0x25 => {
            let raw_bytes = width.checked_mul(5)? >> 2;
            let stride = (raw_bytes.checked_add(79)? / 80).checked_mul(80)?;
            let len = stride.checked_mul(height)?;
            res.num_planes = 1;
            res.stride = stride;
            res.scanline = height;
            res.plane_len[0] = len;
            res.total_size = align_page_checked(len)?;
        }
        // RAW12 (0x26): ceil(w*3/2 / 48) * 48
        0x26 => {
            let raw_bytes = width.checked_mul(3)? >> 1;
            let stride = (raw_bytes.checked_add(47)? / 48).checked_mul(48)?;
            let len = stride.checked_mul(height)?;
            res.num_planes = 1;
            res.stride = stride;
            res.scanline = height;
            res.plane_len[0] = len;
            res.total_size = align_page_checked(len)?;
        }
        // RAW14 (0x29 / 0x40000002): align(w*14/8, 64)
        0x29 | 0x4000_0002 => {
            let raw_bytes = width.checked_mul(14)? >> 3;
            let stride = align_up_checked(raw_bytes, 64)?;
            let len = stride.checked_mul(height)?;
            res.num_planes = 1;
            res.stride = stride;
            res.scanline = height;
            res.plane_len[0] = len;
            res.total_size = align_page_checked(len)?;
        }
        // P010 / 10-bit 2-plane YUV (0x36 / 0x201e / 0x40000003)
        0x36 | 0x201e | 0x4000_0003 => {
            let stride = align_up_checked(width.checked_mul(2)?, p.width_align)?;
            let scanline = align_up_checked(height, p.height_align)?;
            let y_len = align_up_checked(stride.checked_mul(scanline)?, p.plane_align)?;
            let uv_scan = align_up_checked(height / 2, (p.height_align / 2).max(1))?;
            let uv_len = align_up_checked(stride.checked_mul(uv_scan)?, p.plane_align)?;
            res.num_planes = 2;
            res.stride = stride;
            res.scanline = scanline;
            res.plane_len[0] = y_len;
            res.plane_len[1] = uv_len;
            res.total_size = align_page_checked(y_len.checked_add(uv_len)?)?;
        }
        // 3-plane 16-bit/channel (0x2104)
        0x2104 => {
            let stride = align_up_checked(width.checked_mul(2)?, 128)?;
            let plane = stride.checked_mul(height)?;
            res.num_planes = 3;
            res.stride = stride;
            res.scanline = height;
            res.plane_len = [plane, plane, plane];
            res.total_size = plane.checked_mul(3)?;
        }
        // 1-plane 12-byte/pixel (0x2108)
        0x2108 => {
            let stride = width.checked_mul(12)?;
            let len = stride.checked_mul(height)?;
            res.num_planes = 1;
            res.stride = stride;
            res.scanline = height;
            res.plane_len[0] = len;
            res.total_size = len;
        }
        // Y8 (0x20203859)
        0x2020_3859 => {
            let stride = align_up_checked(width, p.width_align)?;
            let scanline = align_up_checked(height, p.height_align)?;
            let len = align_up_checked(stride.checked_mul(scanline)?, p.plane_align)?;
            res.num_planes = 1;
            res.stride = stride;
            res.scanline = scanline;
            res.plane_len[0] = len;
            res.total_size = align_page_checked(len)?;
        }
        // CAM_FORMAT_Y16 (0x20363159)
        0x2036_3159 => {
            let stride = align_up_checked(width, p.width_align)?.checked_mul(2)?;
            let scanline = align_up_checked(height, p.height_align)?;
            let len = align_up_checked(stride.checked_mul(scanline)?, p.plane_align)?;
            res.num_planes = 1;
            res.stride = stride;
            res.scanline = scanline;
            res.plane_len[0] = len;
            res.total_size = align_page_checked(len)?;
        }
        // CAM_FORMAT_NHWC (0x40000004 / 0x40000005 / 0x40000006)
        0x4000_0004 | 0x4000_0005 | 0x4000_0006 => {
            let stride = align_up_checked(width.checked_mul(2)?, 32)?;
            let len = stride.checked_mul(height)?;
            res.num_planes = 1;
            res.stride = stride;
            res.scanline = height;
            res.plane_len[0] = len;
            res.total_size = align_page_checked(len)?;
        }
        // TP10 / UBWC-like 10-bit 2-plane (0x7ffffffc)
        0x7fff_fffc => {
            let raw = (width.checked_add(2)? / 3).checked_mul(4)?;
            let stride = align_up_checked(raw, 64)?;
            let scanline = align_up_checked(height, p.height_align)?;
            let y_len = align_up_checked(stride.checked_mul(scanline)?, p.plane_align)?;
            let uv_scan = align_up_checked(height / 2, (p.height_align / 2).max(1))?;
            let uv_len = align_up_checked(stride.checked_mul(uv_scan)?, p.plane_align)?;
            res.num_planes = 2;
            res.stride = stride;
            res.scanline = scanline;
            res.plane_len[0] = y_len;
            res.plane_len[1] = uv_len;
            res.total_size = align_page_checked(y_len.checked_add(uv_len)?)?;
        }
        _ => return None,
    }

    Some(res)
}

/// Computes plane count, stride, scanline, plane byte lengths, and total buffer size
/// for all 18 pixel formats supported by `mialgo2::MiaUtil::calcOffset`.
/// Returns `0` on success, `-0x7fffffff` (`0x80000001u32 as i32`) on invalid args/format/overflow.
#[no_mangle]
pub unsafe extern "C" fn yasvara_mialgo_calc_offset(
    format: u32,
    width: u32,
    height: u32,
    blob_size: u32,
    pad: *const MiaPaddingInfo,
    out: *mut MiaLenOffsetInfo,
) -> i32 {
    const ERR_INVALID: i32 = 0x8000_0001u32 as i32;

    if out.is_null() {
        return ERR_INVALID;
    }

    let default_pad = MiaPaddingInfo {
        width_align: 64,
        height_align: 64,
        plane_align: 64,
    };
    let p = if pad.is_null() { default_pad } else { *pad };
    match calc_offset_inner(format, width, height, blob_size, p) {
        Some(res) => {
            *out = res;
            0
        }
        None => ERR_INVALID,
    }
}

/// IEEE-754 FP32 -> FP16 conversion (round-to-nearest-even with subnormal support),
/// matching ARM64 NEON `fcvtn` bit-for-bit across both vector and scalar tail elements.
#[no_mangle]
pub extern "C" fn yasvara_mialgo_float_to_half(x: f32) -> u16 {
    let bits = x.to_bits();
    let sign = ((bits >> 16) & 0x8000) as u16;
    let exp = ((bits >> 23) & 0xff) as i32;
    let mant = bits & 0x007f_ffff;

    if exp == 0xff {
        return if mant == 0 {
            sign | 0x7c00
        } else {
            sign | 0x7e00 | ((mant >> 13) as u16)
        };
    }

    let new_exp = exp - 127 + 15;
    if new_exp >= 31 {
        return sign | 0x7c00;
    }
    if new_exp <= 0 {
        if new_exp < -10 {
            return sign;
        }
        let m = mant | 0x0080_0000;
        let shift = (14 - new_exp) as u32;
        let half_lsb = 1u32 << (shift - 1);
        let mask = (1u32 << shift) - 1;
        let rem = m & mask;
        let mut h = m >> shift;
        if rem > half_lsb || (rem == half_lsb && (h & 1) != 0) {
            h += 1;
        }
        return sign | (h as u16);
    }

    let rem = mant & 0x1fff;
    let mut h = ((new_exp as u32) << 10) | (mant >> 13);
    if rem > 0x1000 || (rem == 0x1000 && (h & 1) != 0) {
        h += 1;
    }
    if h >= 0x7c00 {
        return sign | 0x7c00;
    }
    sign | (h as u16)
}

/// Union-find path-compressed root lookup for `PipelinePruner::pipelineNodePrune`.
#[no_mangle]
pub unsafe extern "C" fn yasvara_mialgo_uf_find(
    parent: *mut u32,
    len: usize,
    mut idx: u32,
) -> u32 {
    if parent.is_null()
        || len > (isize::MAX as usize) / core::mem::size_of::<u32>()
        || (idx as usize) >= len
    {
        return idx;
    }
    let slice = core::slice::from_raw_parts_mut(parent, len);
    let mut root = idx;
    let mut steps = 0usize;
    while (root as usize) < len && slice[root as usize] != root && steps < len {
        root = slice[root as usize];
        steps += 1;
    }
    steps = 0;
    while (idx as usize) < len && slice[idx as usize] != root && steps < len {
        let next = slice[idx as usize];
        slice[idx as usize] = root;
        idx = next;
        steps += 1;
    }
    root
}

/// Union-find link merge: redirects both `up_idx` and `down_idx` roots to `new_idx`.
#[no_mangle]
pub unsafe extern "C" fn yasvara_mialgo_uf_splice(
    parent: *mut u32,
    len: usize,
    up_idx: u32,
    down_idx: u32,
    new_idx: u32,
) {
    if parent.is_null()
        || len > (isize::MAX as usize) / core::mem::size_of::<u32>()
        || (new_idx as usize) >= len
    {
        return;
    }
    let r_up = yasvara_mialgo_uf_find(parent, len, up_idx);
    let r_down = yasvara_mialgo_uf_find(parent, len, down_idx);
    let slice = core::slice::from_raw_parts_mut(parent, len);
    if (r_up as usize) < len {
        slice[r_up as usize] = new_idx;
    }
    if (r_down as usize) < len {
        slice[r_down as usize] = new_idx;
    }
    slice[new_idx as usize] = new_idx;
}

/// Converts Qualcomm 19.2 MHz XO QTimer ticks to microseconds.
#[no_mangle]
pub extern "C" fn yasvara_mialgo_qtimer_to_us(ticks: u64) -> u64 {
    // ticks * 1_000_000 / 19_200_000 == ticks * 5 / 96
    (ticks.saturating_mul(5)) / 96
}

/// 64-byte unrolled ARM64 NEON row copy (strictly NEON, zero SVE/SVE2).
#[cfg(target_arch = "aarch64")]
#[inline(always)]
unsafe fn copy_row_fast(mut dst: *mut u8, mut src: *const u8, mut len: usize) {
    use core::arch::aarch64::{vld1q_u8, vst1q_u8};

    while len >= 64 {
        let v0 = vld1q_u8(src);
        let v1 = vld1q_u8(src.add(16));
        let v2 = vld1q_u8(src.add(32));
        let v3 = vld1q_u8(src.add(48));
        vst1q_u8(dst, v0);
        vst1q_u8(dst.add(16), v1);
        vst1q_u8(dst.add(32), v2);
        vst1q_u8(dst.add(48), v3);
        src = src.add(64);
        dst = dst.add(64);
        len -= 64;
    }
    while len >= 16 {
        let v = vld1q_u8(src);
        vst1q_u8(dst, v);
        src = src.add(16);
        dst = dst.add(16);
        len -= 16;
    }
    if len > 0 {
        core::ptr::copy_nonoverlapping(src, dst, len);
    }
}

#[cfg(not(target_arch = "aarch64"))]
#[inline(always)]
unsafe fn copy_row_fast(dst: *mut u8, src: *const u8, len: usize) {
    core::ptr::copy_nonoverlapping(src, dst, len);
}

/// Strided 2D image plane copy accelerated with 64-byte unrolled ARM64 NEON
/// (`vld1q_u8`/`vst1q_u8`, zero SVE) and a contiguous single-sweep fast path.
/// Returns `0` on success, `-1` on invalid arguments or overflow.
#[no_mangle]
pub unsafe extern "C" fn yasvara_mialgo_copy_plane_2d(
    dst: *mut u8,
    dst_stride: usize,
    src: *const u8,
    src_stride: usize,
    width: usize,
    height: usize,
) -> i32 {
    if width == 0 || height == 0 {
        return 0;
    }
    if dst.is_null() || src.is_null() || dst_stride < width || src_stride < width {
        return -1;
    }
    let last = height - 1;
    let dst_span = match last.checked_mul(dst_stride).and_then(|o| o.checked_add(width)) {
        Some(s) if s <= isize::MAX as usize => s,
        _ => return -1,
    };
    let src_span = match last.checked_mul(src_stride).and_then(|o| o.checked_add(width)) {
        Some(s) if s <= isize::MAX as usize => s,
        _ => return -1,
    };
    let dst_addr = dst as usize;
    let src_addr = src as usize;
    if dst_addr == src_addr && dst_stride == src_stride {
        return 0;
    }
    let overlaps = dst_addr.checked_add(dst_span).map_or(true, |end| src_addr < end)
        && src_addr.checked_add(src_span).map_or(true, |end| dst_addr < end);

    if dst_stride == width && src_stride == width {
        if overlaps {
            core::ptr::copy(src, dst, dst_span);
        } else {
            copy_row_fast(dst, src, dst_span);
        }
        return 0;
    }
    if overlaps {
        let mut y = 0usize;
        while y < height {
            core::ptr::copy(src.add(y * src_stride), dst.add(y * dst_stride), width);
            y += 1;
        }
        return 0;
    }
    let mut y = 0usize;
    while y < height {
        copy_row_fast(dst.add(y * dst_stride), src.add(y * src_stride), width);
        y += 1;
    }
    0
}

/// Batch FP32 -> IEEE-754 FP16 slice conversion.
/// Uses ARM64 NEON `fcvtn`/`fcvtn2` (8 floats/iter + 4 floats/iter, zero SVE) on aarch64.
#[no_mangle]
pub unsafe extern "C" fn yasvara_mialgo_float_to_half_slice(
    src: *const f32,
    dst: *mut u16,
    len: usize,
) {
    if src.is_null()
        || dst.is_null()
        || len == 0
        || len > (isize::MAX as usize) / core::mem::size_of::<f32>()
    {
        return;
    }

    #[cfg(target_arch = "aarch64")]
    {
        let mut s = src;
        let mut d = dst;
        let mut rem = len;

        while rem >= 8 {
            core::arch::asm!(
                "ld1 {{v0.4s, v1.4s}}, [{s}], #32",
                "fcvtn v0.4h, v0.4s",
                "fcvtn2 v0.8h, v1.4s",
                "st1 {{v0.8h}}, [{d}], #16",
                s = inout(reg) s,
                d = inout(reg) d,
                out("v0") _,
                out("v1") _,
                options(nostack),
            );
            rem -= 8;
        }
        if rem >= 4 {
            core::arch::asm!(
                "ld1 {{v0.4s}}, [{s}], #16",
                "fcvtn v0.4h, v0.4s",
                "st1 {{v0.4h}}, [{d}], #8",
                s = inout(reg) s,
                d = inout(reg) d,
                out("v0") _,
                options(nostack),
            );
            rem -= 4;
        }
        let mut i = 0usize;
        while i < rem {
            let v = core::ptr::read_unaligned(s.add(i));
            core::ptr::write_unaligned(d.add(i), yasvara_mialgo_float_to_half(v));
            i += 1;
        }
    }

    #[cfg(not(target_arch = "aarch64"))]
    {
        let mut i = 0usize;
        while i < len {
            let v = core::ptr::read_unaligned(src.add(i));
            core::ptr::write_unaligned(dst.add(i), yasvara_mialgo_float_to_half(v));
            i += 1;
        }
    }
}

/// Clamps face EXIF count to the stock MIVI maximum of 16.
#[no_mangle]
pub extern "C" fn yasvara_mialgo_clamp_face_count(count: u32) -> u32 {
    if count > 16 { 16 } else { count }
}

/// Checks if a format is supported by `QcomPlatformBufferAllocator::isFormatSupport`.
#[no_mangle]
pub extern "C" fn yasvara_mialgo_is_custom_format_supported(
    format: u32,
    debug_enabled: bool,
) -> bool {
    debug_enabled && (format == 0x0f || format == 0x29)
}

/// Evaluates `QcomSessionCustomization::PipelineConcurrencyProcess` policy.
#[no_mangle]
pub extern "C" fn yasvara_mialgo_concurrency_allowed(
    op_mode: u32,
    format: u32,
    meta_allows: bool,
) -> bool {
    if op_mode == 0x8002 {
        format == 0x11 || format == 0x303 || meta_allows
    } else {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_calc_offset_nv12_and_raw() {
        let mut out = MiaLenOffsetInfo::default();
        let pad = MiaPaddingInfo {
            width_align: 64,
            height_align: 64,
            plane_align: 64,
        };
        unsafe {
            assert_eq!(yasvara_mialgo_calc_offset(0x23, 4096, 3072, 0, &pad, &mut out), 0);
            assert_eq!(out.num_planes, 2);
            assert_eq!(out.stride, 4096);
            assert_eq!(out.scanline, 3072);
            assert_eq!(out.total_size % 4096, 0);

            assert_eq!(yasvara_mialgo_calc_offset(0x25, 4000, 3000, 0, &pad, &mut out), 0);
            assert_eq!(out.num_planes, 1);
            assert_eq!(out.stride, 5040); // ceil(5000/80)*80 = 63*80

            // BLOB with 0 size must error
            assert_ne!(yasvara_mialgo_calc_offset(0x21, 0, 0, 0, &pad, &mut out), 0);
            assert_eq!(yasvara_mialgo_calc_offset(0x21, 0, 0, 123456, &pad, &mut out), 0);
            assert_eq!(out.total_size, 123456);
        }
    }

    #[test]
    fn test_float_to_half() {
        assert_eq!(yasvara_mialgo_float_to_half(0.0), 0x0000);
        assert_eq!(yasvara_mialgo_float_to_half(1.0), 0x3c00);
        assert_eq!(yasvara_mialgo_float_to_half(-2.0), 0xc000);
        assert_eq!(yasvara_mialgo_float_to_half(f32::INFINITY), 0x7c00);
    }

    #[test]
    fn test_float_to_half_slice() {
        let src = [0.0f32, 1.0, -2.0, 0.5, 65504.0, -0.25, 3.0, 4.0, f32::INFINITY, -1.0, 2.0];
        let mut dst = [0u16; 11];
        unsafe {
            yasvara_mialgo_float_to_half_slice(src.as_ptr(), dst.as_mut_ptr(), src.len());
        }
        assert_eq!(dst[0], 0x0000);
        assert_eq!(dst[1], 0x3c00);
        assert_eq!(dst[2], 0xc000);
        assert_eq!(dst[3], 0x3800);
        assert_eq!(dst[8], 0x7c00);
        assert_eq!(dst[9], 0xbc00);
        assert_eq!(dst[10], 0x4000);
    }

    #[test]
    fn test_copy_plane_2d() {
        // Contiguous fast path (75 bytes * 3 rows = 225 bytes, exercises 64B + 16B + tail)
        let mut src = [0u8; 75 * 3];
        for (i, b) in src.iter_mut().enumerate() {
            *b = (i.wrapping_mul(31) & 0xff) as u8;
        }
        let mut dst = [0u8; 75 * 3];
        unsafe {
            assert_eq!(yasvara_mialgo_copy_plane_2d(dst.as_mut_ptr(), 75, src.as_ptr(), 75, 75, 3), 0);
        }
        assert_eq!(dst, src);

        // Strided 2D copy (width=70, src_stride=96, dst_stride=128, height=4)
        let mut s2 = [0u8; 96 * 4];
        for y in 0..4 {
            for x in 0..70 {
                s2[y * 96 + x] = ((y * 70 + x) & 0xff) as u8;
            }
        }
        let mut d2 = [0xAAu8; 128 * 4];
        unsafe {
            assert_eq!(yasvara_mialgo_copy_plane_2d(d2.as_mut_ptr(), 128, s2.as_ptr(), 96, 70, 4), 0);
        }
        for y in 0..4 {
            assert_eq!(&d2[y * 128..y * 128 + 70], &s2[y * 96..y * 96 + 70]);
            // Padding bytes beyond width must stay untouched
            assert_eq!(d2[y * 128 + 70], 0xAA);
        }

        // Invalid stride rejected
        unsafe {
            assert_eq!(yasvara_mialgo_copy_plane_2d(d2.as_mut_ptr(), 32, s2.as_ptr(), 96, 70, 4), -1);
        }
    }

    #[test]
    fn test_custom_helpers() {
        assert_eq!(yasvara_mialgo_clamp_face_count(5), 5);
        assert_eq!(yasvara_mialgo_clamp_face_count(32), 16);
        assert!(yasvara_mialgo_is_custom_format_supported(0x0f, true));
        assert!(yasvara_mialgo_is_custom_format_supported(0x29, true));
        assert!(!yasvara_mialgo_is_custom_format_supported(0x23, true));
        assert!(!yasvara_mialgo_is_custom_format_supported(0x0f, false));
        assert!(yasvara_mialgo_concurrency_allowed(0x8002, 0x11, false));
        assert!(yasvara_mialgo_concurrency_allowed(0x8002, 0x303, false));
        assert!(!yasvara_mialgo_concurrency_allowed(0x8002, 0x23, false));
        assert!(yasvara_mialgo_concurrency_allowed(0x8002, 0x23, true));
        assert!(yasvara_mialgo_concurrency_allowed(0x8001, 0x23, false));
    }

    #[test]
    fn test_uf_splice() {
        let mut p = [0u32, 1, 2, 3, 4];
        unsafe {
            yasvara_mialgo_uf_splice(p.as_mut_ptr(), p.len(), 0, 1, 3);
            yasvara_mialgo_uf_splice(p.as_mut_ptr(), p.len(), 3, 2, 4);
            assert_eq!(yasvara_mialgo_uf_find(p.as_mut_ptr(), p.len(), 0), 4);
            assert_eq!(yasvara_mialgo_uf_find(p.as_mut_ptr(), p.len(), 1), 4);
            assert_eq!(yasvara_mialgo_uf_find(p.as_mut_ptr(), p.len(), 2), 4);
        }
    }

    #[test]
    fn test_qtimer() {
        assert_eq!(yasvara_mialgo_qtimer_to_us(19_200_000), 1_000_000);
    }
}
