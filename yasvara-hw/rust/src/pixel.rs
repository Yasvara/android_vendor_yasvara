// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! AArch64 NEON RGBA8 pixel swizzle and exact alpha premultiplication primitives
//! for compositor, theme-core, and display libraries, with scalar fallbacks.

// ---------------------------------------------------------------------------
// In-place & copy RGBA8 <-> BGRA8 channel swizzle
// ---------------------------------------------------------------------------

/// Scalar in-place RGBA8 <-> BGRA8 swizzle (`buf.len() / 4` pixels; trailing bytes untouched).
pub fn swizzle_rb_rgba8_scalar(buf: &mut [u8]) {
    for px in buf.chunks_exact_mut(4) {
        px.swap(0, 2);
    }
}

/// NEON-accelerated in-place RGBA8 <-> BGRA8 swizzle (`vqtbl1q_u8` 64B/16B unrolled + scalar tail).
pub fn swizzle_rb_rgba8(buf: &mut [u8]) {
    let pixel_bytes = buf.len() & !3;
    if pixel_bytes == 0 {
        return;
    }
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: NEON (ASIMD) is baseline on all AArch64 targets; `pixel_bytes <= buf.len()`.
        unsafe {
            swizzle_rb_rgba8_aarch64(&mut buf[..pixel_bytes]);
        }
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        swizzle_rb_rgba8_scalar(&mut buf[..pixel_bytes]);
    }
}

#[cfg(target_arch = "aarch64")]
unsafe fn swizzle_rb_rgba8_aarch64(buf: &mut [u8]) {
    use core::arch::aarch64::{vld1q_u8, vqtbl1q_u8, vst1q_u8};

    const SWIZZLE_MASK: [u8; 16] = [2, 1, 0, 3, 6, 5, 4, 7, 10, 9, 8, 11, 14, 13, 12, 15];
    let mask = vld1q_u8(SWIZZLE_MASK.as_ptr());

    let len = buf.len();
    let ptr = buf.as_mut_ptr();
    let mut i = 0usize;

    while i + 64 <= len {
        let v0 = vld1q_u8(ptr.add(i));
        let v1 = vld1q_u8(ptr.add(i + 16));
        let v2 = vld1q_u8(ptr.add(i + 32));
        let v3 = vld1q_u8(ptr.add(i + 48));

        vst1q_u8(ptr.add(i), vqtbl1q_u8(v0, mask));
        vst1q_u8(ptr.add(i + 16), vqtbl1q_u8(v1, mask));
        vst1q_u8(ptr.add(i + 32), vqtbl1q_u8(v2, mask));
        vst1q_u8(ptr.add(i + 48), vqtbl1q_u8(v3, mask));
        i += 64;
    }

    while i + 16 <= len {
        let v = vld1q_u8(ptr.add(i));
        vst1q_u8(ptr.add(i), vqtbl1q_u8(v, mask));
        i += 16;
    }

    if i < len {
        swizzle_rb_rgba8_scalar(&mut buf[i..]);
    }
}

/// Scalar copying RGBA8 <-> BGRA8 swizzle over `min(src.len(), dst.len()) & !3` bytes.
pub fn swizzle_rb_rgba8_copy_scalar(src: &[u8], dst: &mut [u8]) {
    let pixel_bytes = src.len().min(dst.len()) & !3;
    let mut i = 0usize;
    while i < pixel_bytes {
        dst[i] = src[i + 2];
        dst[i + 1] = src[i + 1];
        dst[i + 2] = src[i];
        dst[i + 3] = src[i + 3];
        i += 4;
    }
}

/// NEON-accelerated copying RGBA8 <-> BGRA8 swizzle (`vqtbl1q_u8` 64B/16B unrolled + scalar tail).
pub fn swizzle_rb_rgba8_copy(src: &[u8], dst: &mut [u8]) {
    let pixel_bytes = src.len().min(dst.len()) & !3;
    if pixel_bytes == 0 {
        return;
    }
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: NEON (ASIMD) is baseline on all AArch64 targets; slice bounds are verified.
        unsafe {
            swizzle_rb_rgba8_copy_aarch64(&src[..pixel_bytes], &mut dst[..pixel_bytes]);
        }
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        swizzle_rb_rgba8_copy_scalar(&src[..pixel_bytes], &mut dst[..pixel_bytes]);
    }
}

#[cfg(target_arch = "aarch64")]
unsafe fn swizzle_rb_rgba8_copy_aarch64(src: &[u8], dst: &mut [u8]) {
    use core::arch::aarch64::{vld1q_u8, vqtbl1q_u8, vst1q_u8};

    const SWIZZLE_MASK: [u8; 16] = [2, 1, 0, 3, 6, 5, 4, 7, 10, 9, 8, 11, 14, 13, 12, 15];
    let mask = vld1q_u8(SWIZZLE_MASK.as_ptr());

    let len = src.len();
    let s_ptr = src.as_ptr();
    let d_ptr = dst.as_mut_ptr();
    let mut i = 0usize;

    while i + 64 <= len {
        let v0 = vld1q_u8(s_ptr.add(i));
        let v1 = vld1q_u8(s_ptr.add(i + 16));
        let v2 = vld1q_u8(s_ptr.add(i + 32));
        let v3 = vld1q_u8(s_ptr.add(i + 48));

        vst1q_u8(d_ptr.add(i), vqtbl1q_u8(v0, mask));
        vst1q_u8(d_ptr.add(i + 16), vqtbl1q_u8(v1, mask));
        vst1q_u8(d_ptr.add(i + 32), vqtbl1q_u8(v2, mask));
        vst1q_u8(d_ptr.add(i + 48), vqtbl1q_u8(v3, mask));
        i += 64;
    }

    while i + 16 <= len {
        let v = vld1q_u8(s_ptr.add(i));
        vst1q_u8(d_ptr.add(i), vqtbl1q_u8(v, mask));
        i += 16;
    }

    if i < len {
        swizzle_rb_rgba8_copy_scalar(&src[i..], &mut dst[i..]);
    }
}

// ---------------------------------------------------------------------------
// Exact 8-bit RGBA alpha premultiplication: (c * a + 127) / 255
// ---------------------------------------------------------------------------

/// Exact division by 255 with round-to-nearest: `(c * a + 127) / 255`.
///
/// Equivalent to `((c * a + 128) + ((c * a + 128) >> 8)) >> 8` for all `c, a in 0..=255`.
#[inline(always)]
const fn mul_div255_round(c: u8, a: u8) -> u8 {
    let t = (c as u32) * (a as u32) + 128;
    ((t + (t >> 8)) >> 8) as u8
}

/// Scalar in-place RGBA8 alpha premultiplication with exact `(c * a + 127) / 255` rounding.
pub fn premul_rgba8_scalar(buf: &mut [u8]) {
    for px in buf.chunks_exact_mut(4) {
        let a = px[3];
        px[0] = mul_div255_round(px[0], a);
        px[1] = mul_div255_round(px[1], a);
        px[2] = mul_div255_round(px[2], a);
    }
}

/// NEON-accelerated in-place RGBA8 alpha premultiplication (`(c * a + 127) / 255` exact rounding).
pub fn premul_rgba8(buf: &mut [u8]) {
    let pixel_bytes = buf.len() & !3;
    if pixel_bytes == 0 {
        return;
    }
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: NEON (ASIMD) is baseline on all AArch64 targets; `pixel_bytes <= buf.len()`.
        unsafe {
            premul_rgba8_aarch64(&mut buf[..pixel_bytes]);
        }
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        premul_rgba8_scalar(&mut buf[..pixel_bytes]);
    }
}

#[cfg(target_arch = "aarch64")]
#[inline(always)]
unsafe fn premul_channel_aarch64(
    c: core::arch::aarch64::uint8x16_t,
    a: core::arch::aarch64::uint8x16_t,
    bias: core::arch::aarch64::uint16x8_t,
) -> core::arch::aarch64::uint8x16_t {
    use core::arch::aarch64::{
        vaddhn_high_u16, vaddhn_u16, vget_low_u8, vmlal_high_u8, vmlal_u8, vshrq_n_u16,
    };

    // Fused `umlal`/`umlal2` computes `c * a + 128`, then `addhn`/`addhn2` computes
    // `((t + (t >> 8)) >> 8) as u8` with 17-bit internal sum (zero overflow, exact /255).
    let lo = vmlal_u8(bias, vget_low_u8(c), vget_low_u8(a));
    let hi = vmlal_high_u8(bias, c, a);
    let lo_out = vaddhn_u16(lo, vshrq_n_u16::<8>(lo));
    vaddhn_high_u16(lo_out, hi, vshrq_n_u16::<8>(hi))
}

#[cfg(target_arch = "aarch64")]
#[inline(always)]
unsafe fn premul_channel_aarch64_8(
    c: core::arch::aarch64::uint8x8_t,
    a: core::arch::aarch64::uint8x8_t,
    bias: core::arch::aarch64::uint16x8_t,
) -> core::arch::aarch64::uint8x8_t {
    use core::arch::aarch64::{vaddhn_u16, vmlal_u8, vshrq_n_u16};

    let t = vmlal_u8(bias, c, a);
    vaddhn_u16(t, vshrq_n_u16::<8>(t))
}

#[cfg(target_arch = "aarch64")]
unsafe fn premul_rgba8_aarch64(buf: &mut [u8]) {
    use core::arch::aarch64::{
        uint8x16x4_t, uint8x8x4_t, vdupq_n_u16, vld4_u8, vld4q_u8, vst4_u8, vst4q_u8,
    };

    let bias = vdupq_n_u16(128);
    let len = buf.len();
    let ptr = buf.as_mut_ptr();
    let mut i = 0usize;

    // 16 RGBA8 pixels (64 bytes) per iteration via de-interleaved `vld4q_u8` / `vst4q_u8`.
    while i + 64 <= len {
        let rgba = vld4q_u8(ptr.add(i));
        let a = rgba.3;
        let r = premul_channel_aarch64(rgba.0, a, bias);
        let g = premul_channel_aarch64(rgba.1, a, bias);
        let b = premul_channel_aarch64(rgba.2, a, bias);
        vst4q_u8(ptr.add(i), uint8x16x4_t(r, g, b, a));
        i += 64;
    }

    // 8 RGBA8 pixels (32 bytes) NEON tail before scalar remainder.
    if i + 32 <= len {
        let rgba = vld4_u8(ptr.add(i));
        let a = rgba.3;
        let r = premul_channel_aarch64_8(rgba.0, a, bias);
        let g = premul_channel_aarch64_8(rgba.1, a, bias);
        let b = premul_channel_aarch64_8(rgba.2, a, bias);
        vst4_u8(ptr.add(i), uint8x8x4_t(r, g, b, a));
        i += 32;
    }

    if i < len {
        premul_rgba8_scalar(&mut buf[i..]);
    }
}

// ---------------------------------------------------------------------------
// Optional C FFI wrappers (`feature = "ffi"`)
// ---------------------------------------------------------------------------

/// C ABI wrapper for [`swizzle_rb_rgba8`].
#[cfg(feature = "ffi")]
#[no_mangle]
pub unsafe extern "C" fn yasvara_hw_swizzle_rb_rgba8(buf: *mut u8, len: usize) {
    if buf.is_null() || len < 4 || len > isize::MAX as usize {
        return;
    }
    swizzle_rb_rgba8(core::slice::from_raw_parts_mut(buf, len));
}

/// C ABI wrapper for [`swizzle_rb_rgba8_copy`].
#[cfg(feature = "ffi")]
#[no_mangle]
pub unsafe extern "C" fn yasvara_hw_swizzle_rb_rgba8_copy(
    src: *const u8,
    dst: *mut u8,
    len: usize,
) {
    if src.is_null() || dst.is_null() || len < 4 || len > isize::MAX as usize {
        return;
    }
    if src == dst as *const u8 {
        swizzle_rb_rgba8(core::slice::from_raw_parts_mut(dst, len));
        return;
    }
    let s = core::slice::from_raw_parts(src, len);
    let d = core::slice::from_raw_parts_mut(dst, len);
    swizzle_rb_rgba8_copy(s, d);
}

/// C ABI wrapper for [`premul_rgba8`].
#[cfg(feature = "ffi")]
#[no_mangle]
pub unsafe extern "C" fn yasvara_hw_premul_rgba8(buf: *mut u8, len: usize) {
    if buf.is_null() || len < 4 || len > isize::MAX as usize {
        return;
    }
    premul_rgba8(core::slice::from_raw_parts_mut(buf, len));
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn mul_div255_exact_all_256x256_pairs() {
        for c in 0u16..=255 {
            for a in 0u16..=255 {
                let exact = ((c as u32 * a as u32) + 127) / 255;
                assert_eq!(mul_div255_round(c as u8, a as u8) as u32, exact);
            }
        }
    }

    #[test]
    fn swizzle_rb_in_place_and_copy_parity() {
        for pixels in [0usize, 1, 3, 4, 5, 15, 16, 17, 35] {
            let len = pixels * 4 + 2; // include 2 trailing non-pixel bytes
            let mut orig = vec![0u8; len];
            for (i, b) in orig.iter_mut().enumerate() {
                *b = (i.wrapping_mul(37).wrapping_add(11)) as u8;
            }

            let mut a = orig.clone();
            let mut b = orig.clone();
            swizzle_rb_rgba8(&mut a);
            swizzle_rb_rgba8_scalar(&mut b);
            assert_eq!(a, b);

            let mut c = vec![0xEEu8; len];
            let mut d = vec![0xEEu8; len];
            swizzle_rb_rgba8_copy(&orig, &mut c);
            swizzle_rb_rgba8_copy_scalar(&orig, &mut d);
            assert_eq!(c, d);
            assert_eq!(&c[..pixels * 4], &a[..pixels * 4]);
            // Trailing non-pixel bytes remain untouched
            assert_eq!(&c[pixels * 4..], &[0xEE, 0xEE]);
        }
    }

    #[test]
    fn premul_rgba8_parity_and_boundaries() {
        let mut buf = vec![
            255, 128, 64, 0, // alpha = 0 -> RGB becomes 0
            255, 128, 64, 255, // alpha = 255 -> RGB unchanged
            255, 128, 1, 128, // half alpha exact rounding
        ];
        premul_rgba8(&mut buf);
        assert_eq!(
            buf,
            vec![
                0, 0, 0, 0, //
                255, 128, 64, 255, //
                128, 64, 1, 128,
            ]
        );

        let mut fast = vec![0u8; 64 * 4 + 12];
        for (i, b) in fast.iter_mut().enumerate() {
            *b = (i.wrapping_mul(53).wrapping_add(7)) as u8;
        }
        let mut ref_buf = fast.clone();
        premul_rgba8(&mut fast);
        premul_rgba8_scalar(&mut ref_buf);
        assert_eq!(fast, ref_buf);
    }
}
