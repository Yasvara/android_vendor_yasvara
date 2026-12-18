// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! `#![no_std]` zero-allocation SnapAlloc Constraint Manager & Parser hotpath.
//!
//! Target: POCO F7 (`onyx`, SM8735 / Snapdragon 8s Gen 4, ARMv9.2-A).
//! Strictly 0 SVE/SVE2 instructions and 0 runtime `getauxval` calls:
//! - ARM64 NEON (`core::arch::aarch64::vmaxq_u32`) for vectorized multi-plane
//!   constraint merging across all 8 planes (`QTI_MAX_NUM_PLANES`).
//! - ARM64 HW CRC32C (`__crc32cd`/`__crc32cw`/`__crc32ch`/`__crc32cb`) with
//!   bit-exact Castagnoli scalar fallback for host tests.
//! - Fixed-size 2-way set-associative (64 sets × 2 ways = 128 entries)
//!   descriptor → layout cache with per-set LRU eviction and 0 heap allocation.
//! - Zero-allocation CRC32C-accelerated pixel format & plane component parser.

#![cfg_attr(not(test), no_std)]
#![allow(clippy::missing_safety_doc)]

#[cfg(all(feature = "standalone", not(test)))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {
        core::hint::spin_loop();
    }
}

pub const YAS_SNAP_MAX_PLANES: usize = 8;
pub const YAS_SNAP_MAX_COMPONENTS: usize = 5;
pub const YAS_SNAP_CACHE_SETS: usize = 64;
pub const YAS_SNAP_CACHE_WAYS: usize = 2;
pub const YAS_SNAP_CACHE_SLOTS: usize = YAS_SNAP_CACHE_SETS * YAS_SNAP_CACHE_WAYS;

pub const YAS_SNAP_OK: i32 = 0;
pub const YAS_SNAP_ERR_BAD_VALUE: i32 = -1;
pub const YAS_SNAP_ERR_UNSUPPORTED: i32 = -2;
pub const YAS_SNAP_ERR_OVERFLOW: i32 = -3;

// PixelFormat constants matching `display/intf/common/PixelFormat.h`
const PF_RGB_888: u32 = 0x3;
const PF_YCBCR_422_I: u32 = 0x14;
const PF_BGR_888: u32 = 0x121;
const PF_YV12: u32 = 0x3231_5659;

// PlaneLayoutComponentType constants matching `PlaneLayoutComponentType.h`
const COMP_Y: u32 = 1 << 0;
const COMP_CB: u32 = 1 << 1;
const COMP_CR: u32 = 1 << 2;
const COMP_R: u32 = 1 << 10;
const COMP_G: u32 = 1 << 11;
const COMP_B: u32 = 1 << 12;
const COMP_RAW: u32 = 1 << 20;
const COMP_BLOB: u32 = 1 << 29;
const COMP_A: u32 = 1 << 30;
const COMP_META: u32 = 1 << 31;

// ===========================================================================
// 1. Hardware CRC32C (Castagnoli 0x82F63B78) — compile-time ISA dispatch
// ===========================================================================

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

#[inline(always)]
pub const fn crc32c_update_u8_scalar(crc: u32, b: u8) -> u32 {
    CRC32C_TABLE[((crc ^ (b as u32)) & 0xFF) as usize] ^ (crc >> 8)
}

#[inline(always)]
pub const fn crc32c_update_u32_scalar(mut crc: u32, v: u32) -> u32 {
    crc = crc32c_update_u8_scalar(crc, (v & 0xFF) as u8);
    crc = crc32c_update_u8_scalar(crc, ((v >> 8) & 0xFF) as u8);
    crc = crc32c_update_u8_scalar(crc, ((v >> 16) & 0xFF) as u8);
    crc32c_update_u8_scalar(crc, ((v >> 24) & 0xFF) as u8)
}

#[inline(always)]
pub const fn crc32c_update_u64_scalar(crc: u32, v: u64) -> u32 {
    let lo = crc32c_update_u32_scalar(crc, v as u32);
    crc32c_update_u32_scalar(lo, (v >> 32) as u32)
}

#[inline(always)]
pub const fn crc32c_bytes_const(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    let mut i = 0usize;
    while i < bytes.len() {
        crc = crc32c_update_u8_scalar(crc, bytes[i]);
        i += 1;
    }
    !crc
}

#[inline(always)]
pub fn crc32c_u64(crc: u32, val: u64) -> u32 {
    #[cfg(all(target_arch = "aarch64", target_feature = "crc"))]
    {
        // SAFETY: `+crc` is enabled at compile time via `yasvara_hw_rust_defaults`.
        unsafe { core::arch::aarch64::__crc32cd(crc, val) }
    }
    #[cfg(not(all(target_arch = "aarch64", target_feature = "crc")))]
    {
        crc32c_update_u64_scalar(crc, val)
    }
}

#[inline(always)]
pub fn crc32c_u32(crc: u32, val: u32) -> u32 {
    #[cfg(all(target_arch = "aarch64", target_feature = "crc"))]
    {
        // SAFETY: `+crc` is enabled at compile time via `yasvara_hw_rust_defaults`.
        unsafe { core::arch::aarch64::__crc32cw(crc, val) }
    }
    #[cfg(not(all(target_arch = "aarch64", target_feature = "crc")))]
    {
        crc32c_update_u32_scalar(crc, val)
    }
}

#[inline(always)]
pub fn crc32c_u8(crc: u32, val: u8) -> u32 {
    #[cfg(all(target_arch = "aarch64", target_feature = "crc"))]
    {
        // SAFETY: `+crc` is enabled at compile time via `yasvara_hw_rust_defaults`.
        unsafe { core::arch::aarch64::__crc32cb(crc, val) }
    }
    #[cfg(not(all(target_arch = "aarch64", target_feature = "crc")))]
    {
        crc32c_update_u8_scalar(crc, val)
    }
}

#[inline]
pub fn crc32c_bytes(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    let mut i = 0usize;
    let len = bytes.len();

    while i + 8 <= len {
        let word = u64::from_le_bytes([
            bytes[i],
            bytes[i + 1],
            bytes[i + 2],
            bytes[i + 3],
            bytes[i + 4],
            bytes[i + 5],
            bytes[i + 6],
            bytes[i + 7],
        ]);
        crc = crc32c_u64(crc, word);
        i += 8;
    }
    if i + 4 <= len {
        let word = u32::from_le_bytes([bytes[i], bytes[i + 1], bytes[i + 2], bytes[i + 3]]);
        crc = crc32c_u32(crc, word);
        i += 4;
    }
    while i < len {
        crc = crc32c_u8(crc, bytes[i]);
        i += 1;
    }
    !crc
}

// ===========================================================================
// 2. ARM64 NEON Vector Primitives (0 SVE/SVE2, 0 runtime getauxval)
// ===========================================================================

/// Element-wise max of 4 `u32` lanes using ARM64 NEON `vmaxq_u32` when available.
#[inline(always)]
pub fn neon_max_u32x4(a: [u32; 4], b: [u32; 4]) -> [u32; 4] {
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    {
        use core::arch::aarch64::{vld1q_u32, vmaxq_u32, vst1q_u32};
        let mut out = [0u32; 4];
        // SAFETY: `+neon` is enabled at compile time; arrays are 4×u32.
        unsafe {
            let va = vld1q_u32(a.as_ptr());
            let vb = vld1q_u32(b.as_ptr());
            let vr = vmaxq_u32(va, vb);
            vst1q_u32(out.as_mut_ptr(), vr);
        }
        out
    }
    #[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
    {
        [
            if a[0] > b[0] { a[0] } else { b[0] },
            if a[1] > b[1] { a[1] } else { b[1] },
            if a[2] > b[2] { a[2] } else { b[2] },
            if a[3] > b[3] { a[3] } else { b[3] },
        ]
    }
}

/// Vectorized power-of-2 alignment rounding for 4 `u32` lanes using NEON
/// (`vaddq_u32` + `vbicq_u32`). Caller guarantees each `align[k]` is a
/// non-zero power of 2 and `val[k] <= u32::MAX - align[k]`.
#[inline(always)]
pub fn neon_align_pow2_u32x4(val: [u32; 4], align: [u32; 4]) -> [u32; 4] {
    let masks = [
        align[0].wrapping_sub(1),
        align[1].wrapping_sub(1),
        align[2].wrapping_sub(1),
        align[3].wrapping_sub(1),
    ];
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    {
        use core::arch::aarch64::{vaddq_u32, vbicq_u32, vld1q_u32, vst1q_u32};
        let mut out = [0u32; 4];
        // SAFETY: `+neon` is enabled at compile time; arrays are 4×u32.
        unsafe {
            let vv = vld1q_u32(val.as_ptr());
            let vm = vld1q_u32(masks.as_ptr());
            let vr = vbicq_u32(vaddq_u32(vv, vm), vm);
            vst1q_u32(out.as_mut_ptr(), vr);
        }
        out
    }
    #[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
    {
        [
            val[0].wrapping_add(masks[0]) & !masks[0],
            val[1].wrapping_add(masks[1]) & !masks[1],
            val[2].wrapping_add(masks[2]) & !masks[2],
            val[3].wrapping_add(masks[3]) & !masks[3],
        ]
    }
}

// ===========================================================================
// 3. Scalar Alignment, GCD/LCM, and Overflow Helpers
// ===========================================================================

/// Exact match to `SnapUtils.h::ALIGN(int operand, int alignment)`.
#[inline]
pub fn align_i32(operand: i32, alignment: i32) -> i32 {
    if alignment <= 1 {
        return operand;
    }
    if operand > i32::MAX - alignment {
        return operand;
    }
    if operand >= 0 && (alignment & (alignment - 1)) == 0 {
        let mask = alignment - 1;
        return (operand + mask) & !mask;
    }
    let rem = operand % alignment;
    if rem == 0 {
        operand
    } else {
        operand - rem + alignment
    }
}

#[inline]
pub const fn gcd_u64(mut a: u64, mut b: u64) -> u64 {
    while b != 0 {
        let t = a % b;
        a = b;
        b = t;
    }
    a
}

/// Exact match to `std::lcm(a, b)` semantics (0 if either operand is 0).
#[inline]
pub const fn lcm_u64(a: u64, b: u64) -> u64 {
    if a == 0 || b == 0 {
        return 0;
    }
    let g = gcd_u64(a, b);
    (a / g).saturating_mul(b)
}

#[inline]
pub const fn lcm_u32(a: u32, b: u32) -> u32 {
    let v = lcm_u64(a as u64, b as u64);
    if v > u32::MAX as u64 {
        u32::MAX
    } else {
        v as u32
    }
}

#[inline]
fn overflow_mul_i32(x: i32, y: i32) -> bool {
    y != 0 && x > (i32::MAX / y)
}

#[inline]
fn overflow_add_i32(x: i32, y: i32) -> bool {
    y > 0 && x > (i32::MAX - y)
}

// ===========================================================================
// 4. FFI Structs & Constraint Merging
// ===========================================================================

#[repr(C)]
#[derive(Copy, Clone, Default, Debug, PartialEq, Eq)]
pub struct YasSnapPlaneConstraint {
    pub horizontal_stride: u64,
    pub scanline: u64,
    pub size_align: u64,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct YasSnapConstraintSet {
    pub planes: [YasSnapPlaneConstraint; YAS_SNAP_MAX_PLANES],
    pub plane_count: u32,
    pub size_align_bytes: u32,
}

impl Default for YasSnapConstraintSet {
    fn default() -> Self {
        Self {
            planes: [YasSnapPlaneConstraint::default(); YAS_SNAP_MAX_PLANES],
            plane_count: 0,
            size_align_bytes: 1,
        }
    }
}

/// Merges `sets[0..set_count]` into `out_merged`:
/// - `horizontal_stride` = max across providers (NEON `vmaxq_u32` for u32 range)
/// - `scanline` = max across providers (NEON `vmaxq_u32` for u32 range)
/// - `plane.size_align` = LCM across providers
/// - `size_align_bytes` = LCM across providers
pub fn merge_constraints_slice(
    sets: &[YasSnapConstraintSet],
    out_merged: &mut YasSnapConstraintSet,
) -> i32 {
    if sets.is_empty() {
        return YAS_SNAP_ERR_BAD_VALUE;
    }
    *out_merged = sets[0];
    let base_planes = (out_merged.plane_count as usize).min(YAS_SNAP_MAX_PLANES);
    out_merged.plane_count = base_planes as u32;

    if sets.len() == 1 {
        return YAS_SNAP_OK;
    }

    for set in &sets[1..] {
        let pcount = (set.plane_count as usize).min(base_planes);
        if pcount > 0 {
            // Vectorized NEON path when all stride/scanline values fit in u32
            // (always true for real display/camera/video buffers).
            let mut fits_u32 = true;
            for j in 0..pcount {
                if (out_merged.planes[j].horizontal_stride
                    | set.planes[j].horizontal_stride
                    | out_merged.planes[j].scanline
                    | set.planes[j].scanline)
                    > (u32::MAX as u64)
                {
                    fits_u32 = false;
                    break;
                }
            }

            if fits_u32 {
                let mut base = 0usize;
                while base < pcount {
                    let mut a_str = [0u32; 4];
                    let mut b_str = [0u32; 4];
                    let mut a_scn = [0u32; 4];
                    let mut b_scn = [0u32; 4];
                    let lanes = (pcount - base).min(4);
                    for k in 0..lanes {
                        let idx = base + k;
                        a_str[k] = out_merged.planes[idx].horizontal_stride as u32;
                        b_str[k] = set.planes[idx].horizontal_stride as u32;
                        a_scn[k] = out_merged.planes[idx].scanline as u32;
                        b_scn[k] = set.planes[idx].scanline as u32;
                    }
                    let m_str = neon_max_u32x4(a_str, b_str);
                    let m_scn = neon_max_u32x4(a_scn, b_scn);
                    for k in 0..lanes {
                        let idx = base + k;
                        out_merged.planes[idx].horizontal_stride = m_str[k] as u64;
                        out_merged.planes[idx].scanline = m_scn[k] as u64;
                        out_merged.planes[idx].size_align =
                            lcm_u64(out_merged.planes[idx].size_align, set.planes[idx].size_align);
                    }
                    base += 4;
                }
            } else {
                for j in 0..pcount {
                    if set.planes[j].horizontal_stride > out_merged.planes[j].horizontal_stride {
                        out_merged.planes[j].horizontal_stride = set.planes[j].horizontal_stride;
                    }
                    if set.planes[j].scanline > out_merged.planes[j].scanline {
                        out_merged.planes[j].scanline = set.planes[j].scanline;
                    }
                    out_merged.planes[j].size_align =
                        lcm_u64(out_merged.planes[j].size_align, set.planes[j].size_align);
                }
            }
        }
        out_merged.size_align_bytes = lcm_u32(out_merged.size_align_bytes, set.size_align_bytes);
    }

    YAS_SNAP_OK
}

// ===========================================================================
// 5. Alignment -> Aligned Constraints
// ===========================================================================

#[repr(C)]
#[derive(Copy, Clone, Default, Debug)]
pub struct YasSnapAlignPlaneIn {
    pub stride_align: u64,
    pub scanline_align: u64,
    pub size_align: u64,
    pub vertical_subsampling: u64,
    pub first_component_type: u32,
    pub _pad: u32,
}

#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct YasSnapAlignRequest {
    pub format: u32,
    pub width: i32,
    pub height: i32,
    pub bits_per_pixel: u32,
    pub plane0_sample_inc_bits: u32,
    pub plane_count: u32,
    pub size_align_bytes: u32,
    pub is_yuv: u8,
    pub _pad: [u8; 3],
    pub planes: [YasSnapAlignPlaneIn; YAS_SNAP_MAX_PLANES],
}

pub fn align_constraints_core(
    req: &YasSnapAlignRequest,
    out_aligned: &mut YasSnapConstraintSet,
) -> i32 {
    let pcount = (req.plane_count as usize).min(YAS_SNAP_MAX_PLANES);
    out_aligned.plane_count = pcount as u32;
    out_aligned.size_align_bytes = req.size_align_bytes;

    let sample_inc_bytes = (req.plane0_sample_inc_bits / 8) as i32;
    let bpp_bytes = (req.bits_per_pixel / 8) as i32;

    // Precompute unaligned stride/scanline operands so power-of-2 alignments can
    // use NEON vectorized alignment rounding in groups of 4 planes.
    let mut raw_strides = [0i32; YAS_SNAP_MAX_PLANES];
    let mut raw_scanlines = [0i32; YAS_SNAP_MAX_PLANES];
    let mut stride_mul_bpp = [false; YAS_SNAP_MAX_PLANES];

    for i in 0..pcount {
        let p = &req.planes[i];
        if req.format == PF_YV12 && p.first_component_type != COMP_Y {
            let half_w = req.width / 2;
            if overflow_mul_i32(half_w, sample_inc_bytes) {
                return YAS_SNAP_ERR_OVERFLOW;
            }
            raw_strides[i] = half_w.wrapping_mul(sample_inc_bytes);
            raw_scanlines[i] = req.height >> 1;
        } else {
            if req.format == PF_RGB_888 || req.format == PF_BGR_888 {
                raw_strides[i] = req.width;
                stride_mul_bpp[i] = true;
            } else {
                if overflow_mul_i32(req.width, sample_inc_bytes) {
                    return YAS_SNAP_ERR_OVERFLOW;
                }
                raw_strides[i] = req.width.wrapping_mul(sample_inc_bytes);
            }

            if req.is_yuv != 0
                && (p.first_component_type == COMP_CB || p.first_component_type == COMP_CR)
            {
                let mut h = req.height;
                if p.vertical_subsampling == 2 {
                    h = h.wrapping_add(1);
                }
                let vsub = if p.vertical_subsampling == 0 {
                    1i32
                } else {
                    p.vertical_subsampling as i32
                };
                raw_scanlines[i] = h / vsub;
            } else {
                raw_scanlines[i] = req.height;
            }
        }
    }

    // Align in 4-plane chunks, using NEON `neon_align_pow2_u32x4` when all
    // active lanes have non-negative operands and safe power-of-2 alignments.
    let mut base = 0usize;
    while base < pcount {
        let lanes = (pcount - base).min(4);
        let mut can_neon_str = lanes >= 2;
        let mut can_neon_scn = lanes >= 2;
        let mut v_str = [0u32; 4];
        let mut a_str = [1u32; 4];
        let mut v_scn = [0u32; 4];
        let mut a_scn = [1u32; 4];

        for k in 0..lanes {
            let idx = base + k;
            let sa = req.planes[idx].stride_align as i32;
            let la = req.planes[idx].scanline_align as i32;
            let rs = raw_strides[idx];
            let rl = raw_scanlines[idx];

            if rs >= 0 && sa >= 1 && (sa & (sa - 1)) == 0 && rs <= i32::MAX - sa {
                v_str[k] = rs as u32;
                a_str[k] = sa as u32;
            } else {
                can_neon_str = false;
            }

            if rl >= 0 && la >= 1 && (la & (la - 1)) == 0 && rl <= i32::MAX - la {
                v_scn[k] = rl as u32;
                a_scn[k] = la as u32;
            } else {
                can_neon_scn = false;
            }
        }

        let aligned_str = if can_neon_str {
            neon_align_pow2_u32x4(v_str, a_str)
        } else {
            [0u32; 4]
        };
        let aligned_scn = if can_neon_scn {
            neon_align_pow2_u32x4(v_scn, a_scn)
        } else {
            [0u32; 4]
        };

        for k in 0..lanes {
            let idx = base + k;
            let s_val = if can_neon_str {
                aligned_str[k] as i32
            } else {
                align_i32(raw_strides[idx], req.planes[idx].stride_align as i32)
            };
            let final_stride = if stride_mul_bpp[idx] {
                s_val.wrapping_mul(bpp_bytes)
            } else {
                s_val
            };
            let final_scanline = if can_neon_scn {
                aligned_scn[k] as i32
            } else {
                align_i32(raw_scanlines[idx], req.planes[idx].scanline_align as i32)
            };

            out_aligned.planes[idx] = YasSnapPlaneConstraint {
                horizontal_stride: final_stride as u64,
                scanline: final_scanline as u64,
                size_align: req.planes[idx].size_align,
            };
        }
        base += 4;
    }

    YAS_SNAP_OK
}

// ===========================================================================
// 6. Constraints -> BufferLayout Plane Offsets & Sizes
// ===========================================================================

#[repr(C)]
#[derive(Copy, Clone, Default, Debug)]
pub struct YasSnapLayoutPlaneIn {
    pub horizontal_stride: u64,
    pub scanline: u64,
    pub size_align: u64,
    pub horizontal_subsampling: u64,
    pub vertical_subsampling: u64,
    pub first_comp_offset_bits: i32,
    pub _pad: i32,
}

#[repr(C)]
#[derive(Copy, Clone, Default, Debug, PartialEq, Eq)]
pub struct YasSnapLayoutCalcPlaneOut {
    pub horizontal_stride_in_bytes: i32,
    pub scanlines: i32,
    pub size_in_bytes: i32,
    pub offset_in_bytes: i32,
    pub clear_comp0_offset: u8,
    pub _pad: [u8; 3],
}

#[repr(C)]
#[derive(Copy, Clone, Default, Debug, PartialEq, Eq)]
pub struct YasSnapLayoutCalcOut {
    pub planes: [YasSnapLayoutCalcPlaneOut; YAS_SNAP_MAX_PLANES],
    pub aligned_width_in_bytes: i32,
    pub aligned_height: i32,
    pub total_size_in_bytes: i32,
}

pub fn compute_buffer_layout_core(
    format: u32,
    planes: &[YasSnapLayoutPlaneIn],
    size_align_bytes: u32,
    out_calc: &mut YasSnapLayoutCalcOut,
) -> i32 {
    if planes.is_empty() || planes.len() > YAS_SNAP_MAX_PLANES {
        return YAS_SNAP_ERR_BAD_VALUE;
    }

    out_calc.aligned_width_in_bytes = planes[0].horizontal_stride as i32;
    out_calc.aligned_height = planes[0].scanline as i32;
    let mut total_size: i32 = 0;
    let mut offset_sum: i32 = 0;

    for (i, p) in planes.iter().enumerate() {
        let stride = p.horizontal_stride as i32;
        let scanlines = p.scanline as i32;
        let size_align = p.size_align as i32;

        if overflow_mul_i32(stride, scanlines) {
            return YAS_SNAP_ERR_OVERFLOW;
        }

        let mut plane_size = align_i32(stride.wrapping_mul(scanlines), size_align);
        let mut plane_offset = offset_sum;
        let mut clear_comp0 = 0u8;

        if format == PF_YCBCR_422_I {
            let hsub = if p.horizontal_subsampling == 0 {
                1i32
            } else {
                p.horizontal_subsampling as i32
            };
            let vsub = if p.vertical_subsampling == 0 {
                1i32
            } else {
                p.vertical_subsampling as i32
            };
            plane_size = align_i32((stride / hsub).wrapping_mul(scanlines / vsub), size_align);
            plane_offset = p.first_comp_offset_bits / 8;
            clear_comp0 = 1;
        }

        if overflow_add_i32(offset_sum, plane_size) {
            return YAS_SNAP_ERR_OVERFLOW;
        }
        offset_sum = offset_sum.wrapping_add(plane_size);

        if overflow_add_i32(total_size, plane_size) {
            return YAS_SNAP_ERR_OVERFLOW;
        }
        total_size = total_size.wrapping_add(plane_size);

        out_calc.planes[i] = YasSnapLayoutCalcPlaneOut {
            horizontal_stride_in_bytes: stride,
            scanlines,
            size_in_bytes: plane_size,
            offset_in_bytes: plane_offset,
            clear_comp0_offset: clear_comp0,
            _pad: [0; 3],
        };
    }

    out_calc.total_size_in_bytes = align_i32(total_size, size_align_bytes as i32);
    YAS_SNAP_OK
}

// ===========================================================================
// 7. HW CRC32C 2-Way Set-Associative Descriptor -> Layout Cache (0 heap)
// ===========================================================================

#[repr(C)]
#[derive(Copy, Clone, Default, Debug, PartialEq, Eq)]
pub struct YasSnapLayoutKey {
    pub usage: u64,
    pub modifier: u64,
    pub format: u32,
    pub width: i32,
    pub height: i32,
    pub layer_count: i32,
    pub ubwc_disabled: u8,
    pub _pad: [u8; 3],
}

#[repr(C)]
#[derive(Copy, Clone, Default, Debug, PartialEq, Eq)]
pub struct YasSnapCachedComponent {
    pub comp_type: u32,
    pub offset_in_bits: i32,
    pub size_in_bits: i32,
}

#[repr(C)]
#[derive(Copy, Clone, Default, Debug, PartialEq, Eq)]
pub struct YasSnapCachedPlane {
    pub offset_in_bytes: i32,
    pub sample_increment_bits: i32,
    pub components: [YasSnapCachedComponent; YAS_SNAP_MAX_COMPONENTS],
    pub component_count: i32,
    pub horizontal_stride_in_bytes: i32,
    pub scanlines: i32,
    pub size_in_bytes: i32,
    pub horizontal_subsampling: i32,
    pub vertical_subsampling: i32,
}

#[repr(C)]
#[derive(Copy, Clone, Default, Debug, PartialEq, Eq)]
pub struct YasSnapLayoutValue {
    pub planes: [YasSnapCachedPlane; YAS_SNAP_MAX_PLANES],
    pub plane_count: i32,
    pub size_in_bytes: i32,
    pub bpp: i32,
    pub aligned_width_in_bytes: i32,
    pub aligned_height: i32,
    pub alloc_size: u32,
    pub resolved_format: u32,
    pub resolved_usage: u64,
    pub resolved_modifier: u64,
    pub priv_flags_mask: i32,
    pub uncached: u8,
    pub has_modifier_update: u8,
    pub _pad: [u8; 2],
}

#[repr(C)]
#[derive(Copy, Clone, Default)]
pub struct YasSnapLayoutCacheSlot {
    pub key: YasSnapLayoutKey,
    pub value: YasSnapLayoutValue,
    pub hash: u32,
    pub epoch: u32,
    pub valid: u8,
    pub _pad: [u8; 3],
}

#[repr(C)]
pub struct YasSnapLayoutCache {
    pub slots: [YasSnapLayoutCacheSlot; YAS_SNAP_CACHE_SLOTS],
    pub clock: u32,
    pub hits: u32,
    pub misses: u32,
    pub evictions: u32,
}

impl YasSnapLayoutKey {
    #[inline]
    pub fn eq_fields(&self, other: &Self) -> bool {
        self.format == other.format
            && self.width == other.width
            && self.height == other.height
            && self.usage == other.usage
            && self.modifier == other.modifier
            && self.layer_count == other.layer_count
            && self.ubwc_disabled == other.ubwc_disabled
    }

    #[inline]
    pub fn crc32c_hash(&self) -> u32 {
        let mut h = 0xFFFF_FFFFu32;
        h = crc32c_u64(h, self.usage);
        h = crc32c_u64(h, self.modifier);
        let w_fmt = (self.format as u64) | (((self.width as u32) as u64) << 32);
        h = crc32c_u64(h, w_fmt);
        let h_lay = ((self.height as u32) as u64) | (((self.layer_count as u32) as u64) << 32);
        h = crc32c_u64(h, h_lay);
        h = crc32c_u8(h, self.ubwc_disabled);
        !h
    }
}

impl YasSnapLayoutCache {
    pub fn init(&mut self) {
        for slot in self.slots.iter_mut() {
            slot.valid = 0;
            slot.hash = 0;
            slot.epoch = 0;
        }
        self.clock = 1;
        self.hits = 0;
        self.misses = 0;
        self.evictions = 0;
    }

    #[inline]
    pub fn get(&mut self, key: &YasSnapLayoutKey) -> Option<YasSnapLayoutValue> {
        let hash = key.crc32c_hash();
        let set_base = ((hash as usize) & (YAS_SNAP_CACHE_SETS - 1)) * YAS_SNAP_CACHE_WAYS;
        for way in 0..YAS_SNAP_CACHE_WAYS {
            let slot = &mut self.slots[set_base + way];
            if slot.valid != 0 && slot.hash == hash && slot.key.eq_fields(key) {
                self.clock = self.clock.wrapping_add(1);
                slot.epoch = self.clock;
                self.hits = self.hits.wrapping_add(1);
                return Some(slot.value);
            }
        }
        self.misses = self.misses.wrapping_add(1);
        None
    }

    #[inline]
    pub fn put(&mut self, key: &YasSnapLayoutKey, val: &YasSnapLayoutValue) {
        let hash = key.crc32c_hash();
        let set_base = ((hash as usize) & (YAS_SNAP_CACHE_SETS - 1)) * YAS_SNAP_CACHE_WAYS;

        // 1. Update existing matching entry in-place
        for way in 0..YAS_SNAP_CACHE_WAYS {
            let slot = &mut self.slots[set_base + way];
            if slot.valid != 0 && slot.hash == hash && slot.key.eq_fields(key) {
                self.clock = self.clock.wrapping_add(1);
                slot.value = *val;
                slot.epoch = self.clock;
                return;
            }
        }

        // 2. Fill first invalid way
        for way in 0..YAS_SNAP_CACHE_WAYS {
            let slot = &mut self.slots[set_base + way];
            if slot.valid == 0 {
                self.clock = self.clock.wrapping_add(1);
                slot.key = *key;
                slot.value = *val;
                slot.hash = hash;
                slot.epoch = self.clock;
                slot.valid = 1;
                return;
            }
        }

        // 3. Evict LRU way (smallest epoch with wrap-safe comparison)
        let mut victim_way = 0usize;
        let mut oldest_epoch = self.slots[set_base].epoch;
        for way in 1..YAS_SNAP_CACHE_WAYS {
            let ep = self.slots[set_base + way].epoch;
            if (oldest_epoch.wrapping_sub(ep) as i32) > 0 {
                oldest_epoch = ep;
                victim_way = way;
            }
        }
        self.clock = self.clock.wrapping_add(1);
        self.evictions = self.evictions.wrapping_add(1);
        let slot = &mut self.slots[set_base + victim_way];
        slot.key = *key;
        slot.value = *val;
        slot.hash = hash;
        slot.epoch = self.clock;
        slot.valid = 1;
    }
}

// ===========================================================================
// 8. Zero-Alloc CRC32C-Accelerated Parser String -> Enum Lookups
// ===========================================================================

struct FormatEntry {
    hash: u32,
    name: &'static [u8],
    value: u32,
}

const fn fmt_entry(name: &'static [u8], value: u32) -> FormatEntry {
    FormatEntry {
        hash: crc32c_bytes_const(name),
        name,
        value,
    }
}

const PIXEL_FORMAT_TABLE: &[FormatEntry] = &[
    fmt_entry(b"UNSPECIFIED", 0),
    fmt_entry(b"RGBA_8888", 0x1),
    fmt_entry(b"RGBX_8888", 0x2),
    fmt_entry(b"RGB_888", 0x3),
    fmt_entry(b"RGB_565", 0x4),
    fmt_entry(b"BGRA_8888", 0x5),
    fmt_entry(b"RGBA_5551", 0x6),
    fmt_entry(b"RGBA_4444", 0x7),
    fmt_entry(b"YCBCR_422_SP", 0x10),
    fmt_entry(b"YCrCb_420_SP", 0x11),
    fmt_entry(b"YCBCR_422_I", 0x14),
    fmt_entry(b"RGBA_FP16", 0x16),
    fmt_entry(b"RAW16", 0x20),
    fmt_entry(b"BLOB", 0x21),
    fmt_entry(b"IMPLEMENTATION_DEFINED", 0x22),
    fmt_entry(b"YCBCR_420_888", 0x23),
    fmt_entry(b"RAW_OPAQUE", 0x24),
    fmt_entry(b"RAW10", 0x25),
    fmt_entry(b"RAW12", 0x26),
    fmt_entry(b"RGBA_1010102", 0x2B),
    fmt_entry(b"DEPTH_16", 0x30),
    fmt_entry(b"DEPTH_24", 0x31),
    fmt_entry(b"DEPTH_24_STENCIL_8", 0x32),
    fmt_entry(b"DEPTH_32F", 0x33),
    fmt_entry(b"DEPTH_32F_STENCIL_8", 0x34),
    fmt_entry(b"STENCIL_8", 0x35),
    fmt_entry(b"YCBCR_P010", 0x36),
    fmt_entry(b"HSV_888", 0x37),
    fmt_entry(b"R_8", 0x38),
    fmt_entry(b"YCbCr_420_SP", 0x109),
    fmt_entry(b"YCrCb_422_SP", 0x10B),
    fmt_entry(b"RG_88", 0x10E),
    fmt_entry(b"YCbCr_444_SP", 0x10F),
    fmt_entry(b"YCrCb_444_SP", 0x110),
    fmt_entry(b"YCrCb_422_I", 0x111),
    fmt_entry(b"BGRX_8888", 0x112),
    fmt_entry(b"NV21_ZSL", 0x113),
    fmt_entry(b"BGR_565", 0x115),
    fmt_entry(b"ARGB_2101010", 0x117),
    fmt_entry(b"RGBX_1010102", 0x118),
    fmt_entry(b"XRGB_2101010", 0x119),
    fmt_entry(b"BGRA_1010102", 0x11A),
    fmt_entry(b"ABGR_2101010", 0x11B),
    fmt_entry(b"BGRX_1010102", 0x11C),
    fmt_entry(b"XBGR_2101010", 0x11D),
    fmt_entry(b"CbYCrY_422_I", 0x120),
    fmt_entry(b"BGR_888", 0x121),
    fmt_entry(b"RAW8", 0x123),
    fmt_entry(b"RAW14", 0x144),
    fmt_entry(b"Y8", 0x2020_3859),
    fmt_entry(b"Y16", 0x2036_3159),
    fmt_entry(b"YV12", 0x3231_5659),
    fmt_entry(b"TP10", 0x7FA3_0C09),
    fmt_entry(b"COMPRESSED_RGBA_ASTC_4x4_KHR", 0x93B0),
    fmt_entry(b"COMPRESSED_RGBA_ASTC_5x4_KHR", 0x93B1),
    fmt_entry(b"COMPRESSED_RGBA_ASTC_5x5_KHR", 0x93B2),
    fmt_entry(b"COMPRESSED_RGBA_ASTC_6x5_KHR", 0x93B3),
    fmt_entry(b"COMPRESSED_RGBA_ASTC_6x6_KHR", 0x93B4),
    fmt_entry(b"COMPRESSED_RGBA_ASTC_8x5_KHR", 0x93B5),
    fmt_entry(b"COMPRESSED_RGBA_ASTC_8x6_KHR", 0x93B6),
    fmt_entry(b"COMPRESSED_RGBA_ASTC_8x8_KHR", 0x93B7),
    fmt_entry(b"COMPRESSED_RGBA_ASTC_10x5_KHR", 0x93B8),
    fmt_entry(b"COMPRESSED_RGBA_ASTC_10x6_KHR", 0x93B9),
    fmt_entry(b"COMPRESSED_RGBA_ASTC_10x8_KHR", 0x93BA),
    fmt_entry(b"COMPRESSED_RGBA_ASTC_10x10_KHR", 0x93BB),
    fmt_entry(b"COMPRESSED_RGBA_ASTC_12x10_KHR", 0x93BC),
    fmt_entry(b"COMPRESSED_RGBA_ASTC_12x12_KHR", 0x93BD),
    fmt_entry(b"COMPRESSED_SRGB8_ALPHA8_ASTC_4x4_KHR", 0x93D0),
    fmt_entry(b"COMPRESSED_SRGB8_ALPHA8_ASTC_5x4_KHR", 0x93D1),
    fmt_entry(b"COMPRESSED_SRGB8_ALPHA8_ASTC_5x5_KHR", 0x93D2),
    fmt_entry(b"COMPRESSED_SRGB8_ALPHA8_ASTC_6x5_KHR", 0x93D3),
    fmt_entry(b"COMPRESSED_SRGB8_ALPHA8_ASTC_6x6_KHR", 0x93D4),
    fmt_entry(b"COMPRESSED_SRGB8_ALPHA8_ASTC_8x5_KHR", 0x93D5),
    fmt_entry(b"COMPRESSED_SRGB8_ALPHA8_ASTC_8x6_KHR", 0x93D6),
    fmt_entry(b"COMPRESSED_SRGB8_ALPHA8_ASTC_8x8_KHR", 0x93D7),
    fmt_entry(b"COMPRESSED_SRGB8_ALPHA8_ASTC_10x5_KHR", 0x93D8),
    fmt_entry(b"COMPRESSED_SRGB8_ALPHA8_ASTC_10x6_KHR", 0x93D9),
    fmt_entry(b"COMPRESSED_SRGB8_ALPHA8_ASTC_10x8_KHR", 0x93DA),
    fmt_entry(b"COMPRESSED_SRGB8_ALPHA8_ASTC_10x10_KHR", 0x93DB),
    fmt_entry(b"COMPRESSED_SRGB8_ALPHA8_ASTC_12x10_KHR", 0x93DC),
    fmt_entry(b"COMPRESSED_SRGB8_ALPHA8_ASTC_12x12_KHR", 0x93DD),
];

pub fn parse_pixel_format(name: &[u8]) -> Option<u32> {
    if name.is_empty() {
        return None;
    }
    let h = crc32c_bytes(name);
    for entry in PIXEL_FORMAT_TABLE {
        if entry.hash == h && entry.name == name {
            return Some(entry.value);
        }
    }
    None
}

pub fn parse_component_type(name: &[u8]) -> Option<u32> {
    match name {
        b"Y" => Some(COMP_Y),
        b"CB" => Some(COMP_CB),
        b"CR" => Some(COMP_CR),
        b"R" => Some(COMP_R),
        b"G" => Some(COMP_G),
        b"B" => Some(COMP_B),
        b"RAW" => Some(COMP_RAW),
        b"BLOB" => Some(COMP_BLOB),
        b"A" => Some(COMP_A),
        b"META" => Some(COMP_META),
        _ => None,
    }
}

// ===========================================================================
// 9. `extern "C"` FFI Exports
// ===========================================================================

#[no_mangle]
pub unsafe extern "C" fn yas_snap_merge_constraints(
    sets: *const YasSnapConstraintSet,
    set_count: usize,
    out_merged: *mut YasSnapConstraintSet,
) -> i32 {
    if sets.is_null() || out_merged.is_null() || set_count == 0 {
        return YAS_SNAP_ERR_BAD_VALUE;
    }
    let slice = core::slice::from_raw_parts(sets, set_count);
    merge_constraints_slice(slice, &mut *out_merged)
}

#[no_mangle]
pub unsafe extern "C" fn yas_snap_align_constraints(
    req: *const YasSnapAlignRequest,
    out_aligned: *mut YasSnapConstraintSet,
) -> i32 {
    if req.is_null() || out_aligned.is_null() {
        return YAS_SNAP_ERR_BAD_VALUE;
    }
    align_constraints_core(&*req, &mut *out_aligned)
}

#[no_mangle]
pub unsafe extern "C" fn yas_snap_compute_buffer_layout(
    format: u32,
    plane_count: u32,
    size_align_bytes: u32,
    planes: *const YasSnapLayoutPlaneIn,
    out_calc: *mut YasSnapLayoutCalcOut,
) -> i32 {
    if planes.is_null()
        || out_calc.is_null()
        || plane_count == 0
        || (plane_count as usize) > YAS_SNAP_MAX_PLANES
    {
        return YAS_SNAP_ERR_BAD_VALUE;
    }
    let slice = core::slice::from_raw_parts(planes, plane_count as usize);
    compute_buffer_layout_core(format, slice, size_align_bytes, &mut *out_calc)
}

#[no_mangle]
pub unsafe extern "C" fn yas_snap_layout_cache_init(cache: *mut YasSnapLayoutCache) {
    if cache.is_null() {
        return;
    }
    (*cache).init();
}

#[no_mangle]
pub unsafe extern "C" fn yas_snap_layout_key_hash(key: *const YasSnapLayoutKey) -> u32 {
    if key.is_null() {
        return 0;
    }
    (*key).crc32c_hash()
}

#[no_mangle]
pub unsafe extern "C" fn yas_snap_layout_cache_get(
    cache: *mut YasSnapLayoutCache,
    key: *const YasSnapLayoutKey,
    out_val: *mut YasSnapLayoutValue,
) -> bool {
    if cache.is_null() || key.is_null() || out_val.is_null() {
        return false;
    }
    if let Some(v) = (*cache).get(&*key) {
        *out_val = v;
        true
    } else {
        false
    }
}

#[no_mangle]
pub unsafe extern "C" fn yas_snap_layout_cache_put(
    cache: *mut YasSnapLayoutCache,
    key: *const YasSnapLayoutKey,
    val: *const YasSnapLayoutValue,
) {
    if cache.is_null() || key.is_null() || val.is_null() {
        return;
    }
    (*cache).put(&*key, &*val);
}

#[no_mangle]
pub unsafe extern "C" fn yas_snap_layout_cache_clear(cache: *mut YasSnapLayoutCache) {
    if cache.is_null() {
        return;
    }
    (*cache).init();
}

#[no_mangle]
pub unsafe extern "C" fn yas_snap_parse_pixel_format(
    name: *const u8,
    len: usize,
    out_format: *mut u32,
) -> bool {
    if name.is_null() || out_format.is_null() || len == 0 {
        return false;
    }
    let slice = core::slice::from_raw_parts(name, len);
    if let Some(v) = parse_pixel_format(slice) {
        *out_format = v;
        true
    } else {
        false
    }
}

#[no_mangle]
pub unsafe extern "C" fn yas_snap_parse_component_type(
    name: *const u8,
    len: usize,
    out_type: *mut u32,
) -> bool {
    if name.is_null() || out_type.is_null() || len == 0 {
        return false;
    }
    let slice = core::slice::from_raw_parts(name, len);
    if let Some(v) = parse_component_type(slice) {
        *out_type = v;
        true
    } else {
        false
    }
}

#[no_mangle]
pub extern "C" fn yas_snap_align_i32(operand: i32, alignment: i32) -> i32 {
    align_i32(operand, alignment)
}

#[no_mangle]
pub extern "C" fn yas_snap_lcm_u64(a: u64, b: u64) -> u64 {
    lcm_u64(a, b)
}

// ===========================================================================
// 10. Host Unit Tests (`yasvara_snap_constraints_rs_test`)
// ===========================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_lcm_and_align_math() {
        assert_eq!(lcm_u64(0, 64), 0);
        assert_eq!(lcm_u64(64, 0), 0);
        assert_eq!(lcm_u64(64, 128), 128);
        assert_eq!(lcm_u64(192, 128), 384);
        assert_eq!(lcm_u64(4096, 6144), 12288);
        assert_eq!(lcm_u32(256, 384), 768);

        // Power-of-2 and non-power-of-2 alignment parity with SnapUtils.h::ALIGN
        assert_eq!(align_i32(0, 64), 0);
        assert_eq!(align_i32(1, 64), 64);
        assert_eq!(align_i32(64, 64), 64);
        assert_eq!(align_i32(65, 64), 128);
        assert_eq!(align_i32(1080, 32), 1088);
        assert_eq!(align_i32(1920, 64), 1920);
        assert_eq!(align_i32(100, 12), 108);
        assert_eq!(align_i32(108, 12), 108);
        assert_eq!(align_i32(i32::MAX - 10, 64), i32::MAX - 10);
    }

    #[test]
    fn test_neon_vector_primitives() {
        let a = [1088, 544, 256, 128];
        let b = [1024, 640, 256, 512];
        assert_eq!(neon_max_u32x4(a, b), [1088, 640, 256, 512]);

        let vals = [1080, 1920, 541, 1];
        let aligns = [64, 128, 32, 4096];
        assert_eq!(neon_align_pow2_u32x4(vals, aligns), [1088, 1920, 544, 4096]);
    }

    #[test]
    fn test_merge_constraints_multi_provider_yuv() {
        // Simulate Display + Graphics + Video providers for a 3-plane YUV buffer (e.g. YV12)
        let mut disp = YasSnapConstraintSet::default();
        disp.plane_count = 3;
        disp.size_align_bytes = 4096;
        disp.planes[0] = YasSnapPlaneConstraint {
            horizontal_stride: 1920,
            scanline: 1088,
            size_align: 64,
        };
        disp.planes[1] = YasSnapPlaneConstraint {
            horizontal_stride: 960,
            scanline: 544,
            size_align: 64,
        };
        disp.planes[2] = YasSnapPlaneConstraint {
            horizontal_stride: 960,
            scanline: 544,
            size_align: 64,
        };

        let mut gpu = YasSnapConstraintSet::default();
        gpu.plane_count = 3;
        gpu.size_align_bytes = 4096;
        gpu.planes[0] = YasSnapPlaneConstraint {
            horizontal_stride: 2048,
            scanline: 1088,
            size_align: 128,
        };
        gpu.planes[1] = YasSnapPlaneConstraint {
            horizontal_stride: 1024,
            scanline: 544,
            size_align: 96,
        };
        gpu.planes[2] = YasSnapPlaneConstraint {
            horizontal_stride: 1024,
            scanline: 544,
            size_align: 96,
        };

        let mut video = YasSnapConstraintSet::default();
        video.plane_count = 3;
        video.size_align_bytes = 8192;
        video.planes[0] = YasSnapPlaneConstraint {
            horizontal_stride: 1984,
            scanline: 1120,
            size_align: 192,
        };
        video.planes[1] = YasSnapPlaneConstraint {
            horizontal_stride: 1024,
            scanline: 576,
            size_align: 64,
        };
        video.planes[2] = YasSnapPlaneConstraint {
            horizontal_stride: 1024,
            scanline: 576,
            size_align: 64,
        };

        let sets = [disp, gpu, video];
        let mut merged = YasSnapConstraintSet::default();
        assert_eq!(merge_constraints_slice(&sets, &mut merged), YAS_SNAP_OK);

        assert_eq!(merged.plane_count, 3);
        assert_eq!(merged.size_align_bytes, 8192);
        // Plane 0: max(1920, 2048, 1984)=2048, max(1088, 1088, 1120)=1120, lcm(64,128,192)=384
        assert_eq!(merged.planes[0].horizontal_stride, 2048);
        assert_eq!(merged.planes[0].scanline, 1120);
        assert_eq!(merged.planes[0].size_align, 384);
        // Plane 1 & 2: max(960,1024,1024)=1024, max(544,544,576)=576, lcm(64,96,64)=192
        assert_eq!(merged.planes[1].horizontal_stride, 1024);
        assert_eq!(merged.planes[1].scanline, 576);
        assert_eq!(merged.planes[1].size_align, 192);
        assert_eq!(merged.planes[2].horizontal_stride, 1024);
        assert_eq!(merged.planes[2].scanline, 576);
        assert_eq!(merged.planes[2].size_align, 192);
    }

    #[test]
    fn test_align_and_layout_rgba8888_1280x2772() {
        // POCO F7 (onyx) native display resolution 1280x2772 RGBA_8888
        let mut req = YasSnapAlignRequest {
            format: 0x1, // RGBA_8888
            width: 1280,
            height: 2772,
            bits_per_pixel: 32,
            plane0_sample_inc_bits: 32,
            plane_count: 1,
            size_align_bytes: 4096,
            is_yuv: 0,
            _pad: [0; 3],
            planes: [YasSnapAlignPlaneIn::default(); YAS_SNAP_MAX_PLANES],
        };
        req.planes[0] = YasSnapAlignPlaneIn {
            stride_align: 256,
            scanline_align: 16,
            size_align: 4096,
            vertical_subsampling: 1,
            first_component_type: COMP_R,
            _pad: 0,
        };

        let mut aligned = YasSnapConstraintSet::default();
        assert_eq!(align_constraints_core(&req, &mut aligned), YAS_SNAP_OK);
        // 1280 * 4 = 5120 (already 256-aligned), 2772 aligned to 16 = 2784
        assert_eq!(aligned.planes[0].horizontal_stride, 5120);
        assert_eq!(aligned.planes[0].scanline, 2784);

        let plane_in = [YasSnapLayoutPlaneIn {
            horizontal_stride: aligned.planes[0].horizontal_stride,
            scanline: aligned.planes[0].scanline,
            size_align: aligned.planes[0].size_align,
            horizontal_subsampling: 1,
            vertical_subsampling: 1,
            first_comp_offset_bits: 0,
            _pad: 0,
        }];
        let mut calc = YasSnapLayoutCalcOut::default();
        assert_eq!(
            compute_buffer_layout_core(0x1, &plane_in, 4096, &mut calc),
            YAS_SNAP_OK
        );
        assert_eq!(calc.aligned_width_in_bytes, 5120);
        assert_eq!(calc.aligned_height, 2784);
        assert_eq!(calc.planes[0].offset_in_bytes, 0);
        assert_eq!(calc.planes[0].size_in_bytes, align_i32(5120 * 2784, 4096));
        assert_eq!(calc.total_size_in_bytes, calc.planes[0].size_in_bytes);
    }

    #[test]
    fn test_align_and_layout_nv12_and_yv12_and_rgb888() {
        // 1. NV12 (YCbCr_420_SP) with odd height 1081 -> chroma height = (1081+1)/2 = 541 -> align 32 = 544
        let mut nv12 = YasSnapAlignRequest {
            format: 0x109,
            width: 1920,
            height: 1081,
            bits_per_pixel: 12,
            plane0_sample_inc_bits: 8,
            plane_count: 2,
            size_align_bytes: 4096,
            is_yuv: 1,
            _pad: [0; 3],
            planes: [YasSnapAlignPlaneIn::default(); YAS_SNAP_MAX_PLANES],
        };
        nv12.planes[0] = YasSnapAlignPlaneIn {
            stride_align: 128,
            scanline_align: 32,
            size_align: 4096,
            vertical_subsampling: 1,
            first_component_type: COMP_Y,
            _pad: 0,
        };
        nv12.planes[1] = YasSnapAlignPlaneIn {
            stride_align: 128,
            scanline_align: 32,
            size_align: 4096,
            vertical_subsampling: 2,
            first_component_type: COMP_CB,
            _pad: 0,
        };
        let mut aligned = YasSnapConstraintSet::default();
        assert_eq!(align_constraints_core(&nv12, &mut aligned), YAS_SNAP_OK);
        assert_eq!(aligned.planes[0].horizontal_stride, 1920);
        assert_eq!(aligned.planes[0].scanline, 1088);
        assert_eq!(aligned.planes[1].horizontal_stride, 1920);
        assert_eq!(aligned.planes[1].scanline, 544);

        let planes_in = [
            YasSnapLayoutPlaneIn {
                horizontal_stride: 1920,
                scanline: 1088,
                size_align: 4096,
                horizontal_subsampling: 1,
                vertical_subsampling: 1,
                first_comp_offset_bits: 0,
                _pad: 0,
            },
            YasSnapLayoutPlaneIn {
                horizontal_stride: 1920,
                scanline: 544,
                size_align: 4096,
                horizontal_subsampling: 2,
                vertical_subsampling: 2,
                first_comp_offset_bits: 0,
                _pad: 0,
            },
        ];
        let mut calc = YasSnapLayoutCalcOut::default();
        assert_eq!(
            compute_buffer_layout_core(0x109, &planes_in, 4096, &mut calc),
            YAS_SNAP_OK
        );
        assert_eq!(calc.planes[0].offset_in_bytes, 0);
        assert_eq!(calc.planes[1].offset_in_bytes, calc.planes[0].size_in_bytes);
        assert_eq!(
            calc.total_size_in_bytes,
            align_i32(calc.planes[0].size_in_bytes + calc.planes[1].size_in_bytes, 4096)
        );

        // 2. RGB_888 bpp=3 special handling: ALIGN(width, stride_align) * 3
        let mut rgb888 = YasSnapAlignRequest {
            format: PF_RGB_888,
            width: 100,
            height: 64,
            bits_per_pixel: 24,
            plane0_sample_inc_bits: 24,
            plane_count: 1,
            size_align_bytes: 4096,
            is_yuv: 0,
            _pad: [0; 3],
            planes: [YasSnapAlignPlaneIn::default(); YAS_SNAP_MAX_PLANES],
        };
        rgb888.planes[0] = YasSnapAlignPlaneIn {
            stride_align: 64,
            scanline_align: 16,
            size_align: 1,
            vertical_subsampling: 1,
            first_component_type: COMP_R,
            _pad: 0,
        };
        assert_eq!(align_constraints_core(&rgb888, &mut aligned), YAS_SNAP_OK);
        // ALIGN(100, 64) * 3 = 128 * 3 = 384
        assert_eq!(aligned.planes[0].horizontal_stride, 384);
        assert_eq!(aligned.planes[0].scanline, 64);

        // 3. YV12 chroma planes: ALIGN((width / 2) * 1, stride_align) & ALIGN(height >> 1, scanline_align)
        let mut yv12 = YasSnapAlignRequest {
            format: PF_YV12,
            width: 1920,
            height: 1080,
            bits_per_pixel: 12,
            plane0_sample_inc_bits: 8,
            plane_count: 3,
            size_align_bytes: 4096,
            is_yuv: 1,
            _pad: [0; 3],
            planes: [YasSnapAlignPlaneIn::default(); YAS_SNAP_MAX_PLANES],
        };
        yv12.planes[0] = YasSnapAlignPlaneIn {
            stride_align: 64,
            scanline_align: 16,
            size_align: 1,
            vertical_subsampling: 1,
            first_component_type: COMP_Y,
            _pad: 0,
        };
        yv12.planes[1] = YasSnapAlignPlaneIn {
            stride_align: 64,
            scanline_align: 16,
            size_align: 1,
            vertical_subsampling: 2,
            first_component_type: COMP_CR,
            _pad: 0,
        };
        yv12.planes[2] = YasSnapAlignPlaneIn {
            stride_align: 64,
            scanline_align: 16,
            size_align: 1,
            vertical_subsampling: 2,
            first_component_type: COMP_CB,
            _pad: 0,
        };
        assert_eq!(align_constraints_core(&yv12, &mut aligned), YAS_SNAP_OK);
        assert_eq!(aligned.planes[0].horizontal_stride, 1920);
        assert_eq!(aligned.planes[1].horizontal_stride, 960);
        assert_eq!(aligned.planes[1].scanline, 544);
        assert_eq!(aligned.planes[2].horizontal_stride, 960);
        assert_eq!(aligned.planes[2].scanline, 544);
    }

    #[test]
    fn test_crc32c_cache_hit_miss_eviction() {
        let mut cache = YasSnapLayoutCache {
            slots: [YasSnapLayoutCacheSlot::default(); YAS_SNAP_CACHE_SLOTS],
            clock: 0,
            hits: 0,
            misses: 0,
            evictions: 0,
        };
        cache.init();

        let k1 = YasSnapLayoutKey {
            usage: 0x0000_0B00,
            modifier: 0,
            format: 0x1,
            width: 1280,
            height: 2772,
            layer_count: 1,
            ubwc_disabled: 0,
            _pad: [0; 3],
        };
        let mut v1 = YasSnapLayoutValue::default();
        v1.alloc_size = 14_254_080;
        v1.resolved_format = 0x1;
        v1.plane_count = 1;

        assert!(cache.get(&k1).is_none());
        assert_eq!(cache.misses, 1);

        cache.put(&k1, &v1);
        let hit = cache.get(&k1).expect("expected cache hit");
        assert_eq!(hit.alloc_size, 14_254_080);
        assert_eq!(cache.hits, 1);

        // Find two more distinct keys that map to the SAME 2-way set as k1 to test LRU eviction
        let target_set = (k1.crc32c_hash() as usize) & (YAS_SNAP_CACHE_SETS - 1);
        let mut colliding = Vec::new();
        let mut w = 1281i32;
        while colliding.len() < 2 {
            let cand = YasSnapLayoutKey { width: w, ..k1 };
            if ((cand.crc32c_hash() as usize) & (YAS_SNAP_CACHE_SETS - 1)) == target_set {
                colliding.push(cand);
            }
            w += 1;
        }

        let k2 = colliding[0];
        let k3 = colliding[1];
        let mut v2 = v1;
        v2.alloc_size = 20_000_000;
        let mut v3 = v1;
        v3.alloc_size = 30_000_000;

        cache.put(&k2, &v2);
        // Touch k1 so k2 becomes the LRU victim in this 2-way set
        assert!(cache.get(&k1).is_some());
        cache.put(&k3, &v3);

        assert_eq!(cache.evictions, 1);
        assert!(cache.get(&k1).is_some(), "MRU key k1 must survive eviction");
        assert!(cache.get(&k3).is_some(), "Newly inserted k3 must hit");
        assert!(cache.get(&k2).is_none(), "LRU key k2 must have been evicted");
    }

    #[test]
    fn test_crc32c_standard_check_value_and_parser() {
        // RFC 3720 / iSCSI standard CRC32C check value for "123456789" is 0xE3069283
        assert_eq!(crc32c_bytes(b"123456789"), 0xE306_9283);
        assert_eq!(crc32c_bytes_const(b"123456789"), 0xE306_9283);

        assert_eq!(parse_pixel_format(b"RGBA_8888"), Some(0x1));
        assert_eq!(parse_pixel_format(b"YCbCr_420_SP"), Some(0x109));
        assert_eq!(parse_pixel_format(b"YV12"), Some(0x3231_5659));
        assert_eq!(parse_pixel_format(b"TP10"), Some(0x7FA3_0C09));
        assert_eq!(
            parse_pixel_format(b"COMPRESSED_SRGB8_ALPHA8_ASTC_12x12_KHR"),
            Some(0x93DD)
        );
        assert_eq!(parse_pixel_format(b"UNKNOWN_FORMAT"), None);
        assert_eq!(parse_pixel_format(b""), None);

        assert_eq!(parse_component_type(b"Y"), Some(COMP_Y));
        assert_eq!(parse_component_type(b"CB"), Some(COMP_CB));
        assert_eq!(parse_component_type(b"CR"), Some(COMP_CR));
        assert_eq!(parse_component_type(b"META"), Some(COMP_META));
        assert_eq!(parse_component_type(b""), None);
    }
}
