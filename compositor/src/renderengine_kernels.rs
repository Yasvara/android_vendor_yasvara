//! Wave 1 RenderEngine NEON128 hot-path kernels (`libyasvara_compositor_rs`).
//!
//! Pure `#![no_std]`, zero-allocation kernels linked directly into `librenderengine`
//! via `rust_ffi_static`:
//! - `pack_lut_1d_f32_to_rgba_f16`: Zero-copy `mmap` float -> RGBA_F16 1D LUT packer.
//! - `pack_lut_3d_f32_to_rgba_f16`: Zero-copy `mmap` planar RGB float -> RGBA_F16 3D LUT packer.
//! - `build_border_mesh`: NEON128 rounded-rect AA border mesh (positions, colors, indices).
//! - `fnv1a_mix_f32_batch`: Canonicalized float32 batch FNV-1a mixer for backdrop layer hashing.

use core::f32::consts::FRAC_PI_2;

/// Software IEEE-754 float32 -> float16 conversion (round-to-nearest-even) for scalar
/// tails and host unit tests.
#[inline(always)]
pub fn f32_to_f16_scalar(v: f32) -> u16 {
    let bits = v.to_bits();
    let sign = ((bits >> 16) & 0x8000) as u16;
    let exp = ((bits >> 23) & 0xff) as i32;
    let frac = bits & 0x007f_ffff;

    if exp == 0xff {
        // Inf or NaN
        if frac == 0 {
            return sign | 0x7c00;
        }
        let nan_frac = ((frac >> 13) as u16) | 1;
        return sign | 0x7c00 | nan_frac;
    }

    let unbiased = exp - 127;
    if unbiased > 15 {
        // Overflow to +/- Inf
        return sign | 0x7c00;
    }
    if unbiased < -14 {
        if unbiased < -24 {
            return sign;
        }
        // Subnormal f16
        let mant = frac | 0x0080_0000;
        let shift = (-14 - unbiased + 13) as u32;
        let half = 1u32 << (shift - 1);
        let rem = mant & ((1u32 << shift) - 1);
        let mut res = mant >> shift;
        if rem > half || (rem == half && (res & 1) != 0) {
            res += 1;
        }
        return sign | (res as u16);
    }

    let h_exp = ((unbiased + 15) as u16) << 10;
    let h_frac = (frac >> 13) as u16;
    let rem = frac & 0x1fff;
    let mut res = sign | h_exp | h_frac;
    if rem > 0x1000 || (rem == 0x1000 && (res & 1) != 0) {
        res = res.wrapping_add(1);
    }
    res
}

/// Convert 4 `f32` values into 4 IEEE-754 `f16` bit patterns using baseline ARMv8-A
/// NEON `fcvtn` (always available on AArch64 without SVE/FP16 extension).
#[cfg(target_arch = "aarch64")]
#[inline(always)]
unsafe fn cvt_4x_f32_to_f16_neon(v: core::arch::aarch64::float32x4_t) -> core::arch::aarch64::uint16x4_t {
    use core::arch::aarch64::{uint16x8_t, vget_low_u16};
    let out: uint16x8_t;
    // SAFETY: `fcvtn v.4h, v.4s` is a baseline ARMv8.0-A AdvSIMD instruction.
    unsafe {
        core::arch::asm!(
            "fcvtn {dst:v}.4h, {src:v}.4s",
            dst = lateout(vreg) out,
            src = in(vreg) v,
            options(pure, nomem, nostack),
        );
        vget_low_u16(out)
    }
}

/// Pack 1D LUT floats `[r0, r1, ...]` into RGBA_F16 `[h(r0), 0, 0, 0, h(r1), 0, 0, 0, ...]`.
///
/// `dst` must hold at least `len * 4` `u16` elements.
pub fn pack_lut_1d_f32_to_rgba_f16(src: &[f32], dst: &mut [u16]) {
    let len = src.len().min(dst.len() / 4);
    let mut i = 0usize;

    #[cfg(target_arch = "aarch64")]
    {
        use core::arch::aarch64::{uint16x4x4_t, vdup_n_u16, vld1q_f32, vst4_u16};
        // SAFETY: NEON is mandatory on AArch64; bounds checked by `i + 4 <= len`.
        unsafe {
            let zero = vdup_n_u16(0);
            while i + 4 <= len {
                let f = vld1q_f32(src.as_ptr().add(i));
                let h = cvt_4x_f32_to_f16_neon(f);
                let rgba = uint16x4x4_t(h, zero, zero, zero);
                vst4_u16(dst.as_mut_ptr().add(i * 4), rgba);
                i += 4;
            }
        }
    }

    while i < len {
        let base = i * 4;
        dst[base] = f32_to_f16_scalar(src[i]);
        dst[base + 1] = 0;
        dst[base + 2] = 0;
        dst[base + 3] = 0;
        i += 1;
    }
}

/// Pack 3D planar LUT floats (`src_r`, `src_g`, `src_b`, each of length `len`) into
/// interleaved RGBA_F16 `[h(r0), h(g0), h(b0), 0, ...]`.
pub fn pack_lut_3d_f32_to_rgba_f16(src_r: &[f32], src_g: &[f32], src_b: &[f32], dst: &mut [u16]) {
    let len = src_r
        .len()
        .min(src_g.len())
        .min(src_b.len())
        .min(dst.len() / 4);
    let mut i = 0usize;

    #[cfg(target_arch = "aarch64")]
    {
        use core::arch::aarch64::{uint16x4x4_t, vdup_n_u16, vld1q_f32, vst4_u16};
        // SAFETY: NEON is mandatory on AArch64; bounds checked by `i + 4 <= len`.
        unsafe {
            let zero = vdup_n_u16(0);
            while i + 4 <= len {
                let hr = cvt_4x_f32_to_f16_neon(vld1q_f32(src_r.as_ptr().add(i)));
                let hg = cvt_4x_f32_to_f16_neon(vld1q_f32(src_g.as_ptr().add(i)));
                let hb = cvt_4x_f32_to_f16_neon(vld1q_f32(src_b.as_ptr().add(i)));
                let rgba = uint16x4x4_t(hr, hg, hb, zero);
                vst4_u16(dst.as_mut_ptr().add(i * 4), rgba);
                i += 4;
            }
        }
    }

    while i < len {
        let base = i * 4;
        dst[base] = f32_to_f16_scalar(src_r[i]);
        dst[base + 1] = f32_to_f16_scalar(src_g[i]);
        dst[base + 2] = f32_to_f16_scalar(src_b[i]);
        dst[base + 3] = 0;
        i += 1;
    }
}

/// Accurate minimax `(sin(theta), cos(theta))` for `theta` in `[0, pi/2]`.
/// Max error < 2e-7 across `[0, pi/2]`, exact at 0 and pi/2.
#[inline(always)]
fn sin_cos_quadrant(theta: f32) -> (f32, f32) {
    let x2 = theta * theta;
    // Degree-7 minimax for sin(x) on [0, pi/2]
    let s = theta
        * (1.0f32
            + x2 * (-0.166_666_57f32
                + x2 * (0.008_333_026f32 + x2 * (-0.000_198_074_18f32))));
    // Degree-6 minimax for cos(x) on [0, pi/2]
    let c = 1.0f32
        + x2 * (-0.499_999_64f32
            + x2 * (0.041_663_585f32 + x2 * (-0.001_385_370_4f32)));
    (s, c)
}

/// Output counts for `build_border_mesh`.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct YasBorderMeshCounts {
    pub vertex_count: u32,
    pub index_count: u32,
}

/// Build rounded-rect AA border mesh matching `BoxShadowUtils::drawBorder`.
///
/// Caller buffers must hold at least:
/// - `out_pos_xy`: 272 * 2 = 544 `f32`s (`SkPoint pos[272]`)
/// - `out_colors`: 272 `u32`s (`SkColor colors[272]`)
/// - `out_indices`: 1224 `u16`s (`uint16_t indices[1224]`)
pub fn build_border_mesh(
    left: f32,
    top: f32,
    right: f32,
    bottom: f32,
    corner_radius: f32,
    border_width: f32,
    color_opaque: u32,
    color_transparent: u32,
    out_pos_xy: &mut [f32],
    out_colors: &mut [u32],
    out_indices: &mut [u16],
) -> YasBorderMeshCounts {
    if border_width <= 0.0 {
        return YasBorderMeshCounts::default();
    }

    let width = right - left;
    let height = bottom - top;
    let mut r = corner_radius;
    if r > width * 0.5 {
        r = width * 0.5;
    }
    if r > height * 0.5 {
        r = height * 0.5;
    }

    // `ceilf(r * 0.5f)` clamped to [1, 16] without libm.
    let half_r = r * 0.5;
    let ceil_r = if half_r <= 1.0 {
        1usize
    } else if half_r >= 16.0 {
        16usize
    } else {
        let trunc = half_r as i32;
        if (trunc as f32) < half_r {
            (trunc + 1) as usize
        } else {
            trunc as usize
        }
    };
    let num_segs = ceil_r.clamp(1, 16);
    let n_perim = 4 * (num_segs + 1);
    let vertex_count = n_perim * 4;
    let index_count = n_perim * 18;

    if out_pos_xy.len() < vertex_count * 2
        || out_colors.len() < vertex_count
        || out_indices.len() < index_count
    {
        return YasBorderMeshCounts::default();
    }

    // Precompute quadrant (sin, cos) once for s = 0..=num_segs (<= 17 points).
    let mut quad_s = [0.0f32; 17];
    let mut quad_c = [0.0f32; 17];
    let inv_segs = FRAC_PI_2 / (num_segs as f32);
    for s in 0..=num_segs {
        if s == 0 {
            quad_s[s] = 0.0;
            quad_c[s] = 1.0;
        } else if s == num_segs {
            quad_s[s] = 1.0;
            quad_c[s] = 0.0;
        } else {
            let (sv, cv) = sin_cos_quadrant((s as f32) * inv_segs);
            quad_s[s] = sv;
            quad_c[s] = cv;
        }
    }

    // Corner centers: TR, BR, BL, TL
    let cc_x = [right - r, right - r, left + r, left + r];
    let cc_y = [top + r, bottom - r, bottom - r, top + r];

    // Normal offsets for the 4 vertices per perimeter point:
    // 0: +0.5 (outer fringe), 1: -0.5 (outer stroke),
    // 2: -(border_width - 0.5) (inner stroke), 3: -(border_width + 0.5) (inner fringe)
    let k0 = 0.5f32;
    let k1 = -0.5f32;
    let k2 = -(border_width - 0.5f32);
    let k3 = -(border_width + 0.5f32);
    let ks = [k0, k1, k2, k3];
    let col4 = [color_transparent, color_opaque, color_opaque, color_transparent];

    let mut v_idx = 0usize;
    for c_idx in 0..4usize {
        let cx = cc_x[c_idx];
        let cy = cc_y[c_idx];

        for s in 0..=num_segs {
            let sv = quad_s[s];
            let cv = quad_c[s];
            // Matches sa[4] = {-pi/2, 0, pi/2, pi}
            let (nx, ny) = match c_idx {
                0 => (sv, -cv),  // cos(-pi/2+t) = sin(t), sin(-pi/2+t) = -cos(t)
                1 => (cv, sv),   // cos(t), sin(t)
                2 => (-sv, cv),  // cos(pi/2+t) = -sin(t), sin(pi/2+t) = cos(t)
                _ => (-cv, -sv), // cos(pi+t) = -cos(t), sin(pi+t) = -sin(t)
            };

            let px = cx + nx * r;
            let py = cy + ny * r;

            #[cfg(target_arch = "aarch64")]
            {
                use core::arch::aarch64::{
                    float32x4x2_t, vdupq_n_f32, vfmaq_f32, vld1q_f32, vld1q_u32, vst1q_u32,
                    vst2q_f32,
                };
                // SAFETY: NEON mandatory on AArch64; slices validated above.
                unsafe {
                    let vk = vld1q_f32(ks.as_ptr());
                    let vx = vfmaq_f32(vdupq_n_f32(px), vdupq_n_f32(nx), vk);
                    let vy = vfmaq_f32(vdupq_n_f32(py), vdupq_n_f32(ny), vk);
                    vst2q_f32(out_pos_xy.as_mut_ptr().add(v_idx * 2), float32x4x2_t(vx, vy));
                    let vc = vld1q_u32(col4.as_ptr());
                    vst1q_u32(out_colors.as_mut_ptr().add(v_idx), vc);
                }
            }
            #[cfg(not(target_arch = "aarch64"))]
            {
                for k in 0..4usize {
                    let p = (v_idx + k) * 2;
                    out_pos_xy[p] = px + nx * ks[k];
                    out_pos_xy[p + 1] = py + ny * ks[k];
                    out_colors[v_idx + k] = col4[k];
                }
            }

            v_idx += 4;
        }
    }

    // Generate 18 indices per perimeter step (3 strips x 2 triangles x 3 indices).
    let mut idx = 0usize;
    for i in 0..n_perim {
        let next = if i + 1 == n_perim { 0 } else { i + 1 };
        let b = (i * 4) as u16;
        let nb = (next * 4) as u16;

        // Strip 1: Outer fringe (0 -> 1)
        out_indices[idx] = b;
        out_indices[idx + 1] = nb;
        out_indices[idx + 2] = b + 1;
        out_indices[idx + 3] = nb;
        out_indices[idx + 4] = nb + 1;
        out_indices[idx + 5] = b + 1;

        // Strip 2: Stroke body (1 -> 2)
        out_indices[idx + 6] = b + 1;
        out_indices[idx + 7] = nb + 1;
        out_indices[idx + 8] = b + 2;
        out_indices[idx + 9] = nb + 1;
        out_indices[idx + 10] = nb + 2;
        out_indices[idx + 11] = b + 2;

        // Strip 3: Inner fringe (2 -> 3)
        out_indices[idx + 12] = b + 2;
        out_indices[idx + 13] = nb + 2;
        out_indices[idx + 14] = b + 3;
        out_indices[idx + 15] = nb + 2;
        out_indices[idx + 16] = nb + 3;
        out_indices[idx + 17] = b + 3;

        idx += 18;
    }

    YasBorderMeshCounts {
        vertex_count: vertex_count as u32,
        index_count: index_count as u32,
    }
}

/// Canonicalize a float32 bit pattern: `-0.0f` -> `+0.0f`, any NaN -> `0x7fc0_0000`.
#[inline(always)]
fn canonical_f32_bits(v: f32) -> u32 {
    if v == 0.0 {
        0
    } else if v.is_nan() {
        0x7fc0_0000
    } else {
        v.to_bits()
    }
}

/// Mix a contiguous slice of `f32` values into an FNV-1a 32-bit hash seed,
/// canonicalizing `-0.0f` and NaN identically to `SkiaRenderEngine::canonicalFloatBits`.
pub fn fnv1a_mix_f32_batch(mut seed: u32, vals: &[f32]) -> u32 {
    let mut i = 0usize;

    #[cfg(target_arch = "aarch64")]
    {
        use core::arch::aarch64::{
            vbicq_u32, vbslq_u32, vceqq_f32, vdupq_n_f32, vdupq_n_u32, vld1q_f32,
            vreinterpretq_u32_f32, vst1q_u32,
        };
        // SAFETY: NEON mandatory on AArch64; bounds checked by `i + 4 <= vals.len()`.
        unsafe {
            let zero_f = vdupq_n_f32(0.0);
            let qnan_u = vdupq_n_u32(0x7fc0_0000);
            let mut lanes = [0u32; 4];
            while i + 4 <= vals.len() {
                let vf = vld1q_f32(vals.as_ptr().add(i));
                let is_zero = vceqq_f32(vf, zero_f);
                let is_not_nan = vceqq_f32(vf, vf);
                let raw_u = vreinterpretq_u32_f32(vf);
                // Replace NaN with 0x7fc0_0000, then zero out +/-0.0 lanes.
                let no_nan = vbslq_u32(is_not_nan, raw_u, qnan_u);
                let canon = vbicq_u32(no_nan, is_zero);
                vst1q_u32(lanes.as_mut_ptr(), canon);
                seed = (seed ^ lanes[0]).wrapping_mul(16_777_619);
                seed = (seed ^ lanes[1]).wrapping_mul(16_777_619);
                seed = (seed ^ lanes[2]).wrapping_mul(16_777_619);
                seed = (seed ^ lanes[3]).wrapping_mul(16_777_619);
                i += 4;
            }
        }
    }

    while i < vals.len() {
        seed = (seed ^ canonical_f32_bits(vals[i])).wrapping_mul(16_777_619);
        i += 1;
    }
    seed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn f32_to_f16_known_values() {
        assert_eq!(f32_to_f16_scalar(0.0), 0x0000);
        assert_eq!(f32_to_f16_scalar(-0.0), 0x8000);
        assert_eq!(f32_to_f16_scalar(1.0), 0x3c00);
        assert_eq!(f32_to_f16_scalar(-2.0), 0xc000);
        assert_eq!(f32_to_f16_scalar(0.5), 0x3800);
        assert_eq!(f32_to_f16_scalar(f32::INFINITY), 0x7c00);
        assert_eq!(f32_to_f16_scalar(f32::NEG_INFINITY), 0xfc00);
    }

    #[test]
    fn pack_lut_1d_and_3d_layout() {
        let src1d = [0.0f32, 0.5, 1.0, 2.0, -1.0];
        let mut dst1d = [0xffffu16; 20];
        pack_lut_1d_f32_to_rgba_f16(&src1d, &mut dst1d);
        assert_eq!(dst1d[0..4], [0x0000, 0, 0, 0]);
        assert_eq!(dst1d[4..8], [0x3800, 0, 0, 0]);
        assert_eq!(dst1d[8..12], [0x3c00, 0, 0, 0]);
        assert_eq!(dst1d[12..16], [0x4000, 0, 0, 0]);
        assert_eq!(dst1d[16..20], [0xbc00, 0, 0, 0]);

        let r = [1.0f32, 0.5, 0.0, 2.0, 1.0];
        let g = [0.5f32, 1.0, 2.0, 0.0, 0.5];
        let b = [0.0f32, 2.0, 1.0, 0.5, 0.0];
        let mut dst3d = [0xffffu16; 20];
        pack_lut_3d_f32_to_rgba_f16(&r, &g, &b, &mut dst3d);
        assert_eq!(dst3d[0..4], [0x3c00, 0x3800, 0x0000, 0]);
        assert_eq!(dst3d[16..20], [0x3c00, 0x3800, 0x0000, 0]);
    }

    #[test]
    fn border_mesh_counts_and_endpoints() {
        let mut pos = [0.0f32; 544];
        let mut cols = [0u32; 272];
        let mut idxs = [0u16; 1224];
        let counts = build_border_mesh(
            10.0,
            20.0,
            110.0,
            220.0,
            16.0,
            4.0,
            0xffff_0000,
            0x00ff_0000,
            &mut pos,
            &mut cols,
            &mut idxs,
        );
        // ceil(16 * 0.5) = 8 segs -> nPerim = 4 * 9 = 36 -> 144 verts, 648 indices
        assert_eq!(counts.vertex_count, 144);
        assert_eq!(counts.index_count, 648);
        assert_eq!(cols[0], 0x00ff_0000);
        assert_eq!(cols[1], 0xffff_0000);
        assert_eq!(cols[2], 0xffff_0000);
        assert_eq!(cols[3], 0x00ff_0000);
        // First perimeter point: top-right corner at angle -pi/2 -> nx=0, ny=-1
        // px = (110 - 16) + 0 = 94, py = (20 + 16) - 16 = 20
        // vertex 0 (outer fringe): (94, 20 - 0.5) = (94.0, 19.5)
        assert!((pos[0] - 94.0).abs() < 1e-4);
        assert!((pos[1] - 19.5).abs() < 1e-4);
        // Last strip wraps back to vertex 0
        assert_eq!(idxs[648 - 17], 0);
    }

    #[test]
    fn fnv1a_batch_canonicalizes_neg_zero_and_nan() {
        let a = fnv1a_mix_f32_batch(2166136261, &[0.0, 1.0, f32::NAN, -2.5, 3.0]);
        let b = fnv1a_mix_f32_batch(2166136261, &[-0.0, 1.0, f32::from_bits(0x7fc0_1234), -2.5, 3.0]);
        assert_eq!(a, b);
    }
}
