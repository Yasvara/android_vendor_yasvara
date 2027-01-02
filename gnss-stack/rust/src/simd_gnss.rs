// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! ARMv9-a / Snapdragon 8s Gen 4 (`cortex-a720`) **NEON 128-bit** (`core::arch::aarch64::*`)
//! vectorized GNSS hot loops with parity-tested scalar reference fallbacks.
//!
//! Strictly ZERO SVE/SVE2 instructions and ZERO heap allocations on hot paths:
//! 1. NMEA-0183 checksum XOR (`veorq_u8` 16-byte chunks) and `$` / `*` delimiter scan (`vceqq_u8`).
//! 2. Batch satellite list (up to 64 SVs) C/N0 filtering, elevation-weighted signal quality,
//!    min/max/mean C/N0 statistics (`vfmaq_f32`, `vmaxq_f32`, `vminq_f32`, `vcgeq_f32`),
//!    and constellation bitmask packing.
//! 3. WGS-84 geodetic-to-ECEF conversion, vectorized horizontal/3D uncertainty RSS
//!    (`vfmaq_f32` + `vsqrtq_f32`), and Doppler-to-pseudorange-rate batch transforms.

/// WGS-84 semi-major axis $a$ in meters.
pub const WGS84_A: f64 = 6_378_137.0;
/// WGS-84 flattening $f = 1 / 298.257223563$.
pub const WGS84_F: f64 = 1.0 / 298.257_223_563;
/// WGS-84 first eccentricity squared $e^2 = 2f - f^2$.
pub const WGS84_E2: f64 = WGS84_F * (2.0 - WGS84_F);
/// Speed of light in vacuum (m/s).
pub const SPEED_OF_LIGHT_MPS: f64 = 299_792_458.0;

// ---------------------------------------------------------------------------
// 1. Vectorized NMEA-0183 Checksum XOR & `$` / `*` Delimiter Scanner
// ---------------------------------------------------------------------------

/// Scalar reference NMEA XOR checksum over `bytes`.
#[inline]
pub fn nmea_checksum_xor_scalar(bytes: &[u8]) -> u8 {
    let mut acc = 0u8;
    for &b in bytes {
        acc ^= b;
    }
    acc
}

/// NEON 128-bit accelerated NMEA XOR checksum (`veorq_u8` 16-byte chunks + scalar tail).
#[inline]
pub fn nmea_checksum_xor_neon(bytes: &[u8]) -> u8 {
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    {
        // SAFETY: NEON 128-bit is statically enabled on our cortex-a720 target.
        unsafe { nmea_checksum_xor_aarch64(bytes) }
    }
    #[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
    {
        nmea_checksum_xor_scalar(bytes)
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn nmea_checksum_xor_aarch64(bytes: &[u8]) -> u8 {
    use core::arch::aarch64::*;
    let len = bytes.len();
    let ptr = bytes.as_ptr();
    let mut i = 0usize;
    let mut acc_v = vdupq_n_u8(0);

    while i + 32 <= len {
        let v0 = vld1q_u8(ptr.add(i));
        let v1 = vld1q_u8(ptr.add(i + 16));
        acc_v = veorq_u8(acc_v, veorq_u8(v0, v1));
        i += 32;
    }
    while i + 16 <= len {
        let v = vld1q_u8(ptr.add(i));
        acc_v = veorq_u8(acc_v, v);
        i += 16;
    }

    // Horizontal 16-byte XOR reduction using NEON 64-bit halves.
    let lo = vget_low_u8(acc_v);
    let hi = vget_high_u8(acc_v);
    let x8 = veor_u8(lo, hi);
    let raw64 = vget_lane_u64::<0>(vreinterpret_u64_u8(x8));
    let x32 = (raw64 as u32) ^ ((raw64 >> 32) as u32);
    let x16 = (x32 as u16) ^ ((x32 >> 16) as u16);
    let mut acc = (x16 as u8) ^ ((x16 >> 8) as u8);

    while i < len {
        acc ^= *ptr.add(i);
        i += 1;
    }
    acc
}

/// Scalar reference scan for first `$` (`0x24`) and first `*` (`0x2A`) after `$`.
#[inline]
pub fn nmea_find_delimiters_scalar(bytes: &[u8]) -> (Option<usize>, Option<usize>) {
    let start = bytes.iter().position(|&b| b == b'$');
    let star = match start {
        Some(s) => bytes[s + 1..]
            .iter()
            .position(|&b| b == b'*')
            .map(|off| s + 1 + off),
        None => bytes.iter().position(|&b| b == b'*'),
    };
    (start, star)
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
#[inline]
unsafe fn neon_movemask_u8(cmp: core::arch::aarch64::uint8x16_t) -> u16 {
    use core::arch::aarch64::*;
    const WEIGHTS: [u8; 16] = [1, 2, 4, 8, 16, 32, 64, 128, 1, 2, 4, 8, 16, 32, 64, 128];
    let w = vld1q_u8(WEIGHTS.as_ptr());
    let masked = vandq_u8(cmp, w);
    let lo = vaddv_u8(vget_low_u8(masked)) as u16;
    let hi = vaddv_u8(vget_high_u8(masked)) as u16;
    lo | (hi << 8)
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn find_byte_aarch64(bytes: &[u8], needle: u8) -> Option<usize> {
    use core::arch::aarch64::*;
    let len = bytes.len();
    let ptr = bytes.as_ptr();
    let v_needle = vdupq_n_u8(needle);
    let mut i = 0usize;
    while i + 16 <= len {
        let chunk = vld1q_u8(ptr.add(i));
        let cmp = vceqq_u8(chunk, v_needle);
        let c64 = vreinterpretq_u64_u8(cmp);
        if (vgetq_lane_u64::<0>(c64) | vgetq_lane_u64::<1>(c64)) != 0 {
            let mask = neon_movemask_u8(cmp);
            return Some(i + mask.trailing_zeros() as usize);
        }
        i += 16;
    }
    bytes[i..]
        .iter()
        .position(|&b| b == needle)
        .map(|off| i + off)
}

/// NEON 128-bit accelerated `$` / `*` delimiter scanner (`vceqq_u8`).
#[inline]
pub fn nmea_find_delimiters_neon(bytes: &[u8]) -> (Option<usize>, Option<usize>) {
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    {
        // SAFETY: NEON 128-bit is statically enabled on our cortex-a720 target.
        unsafe {
            let start = find_byte_aarch64(bytes, b'$');
            let star = match start {
                Some(s) => find_byte_aarch64(&bytes[s + 1..], b'*').map(|off| s + 1 + off),
                None => find_byte_aarch64(bytes, b'*'),
            };
            (start, star)
        }
    }
    #[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
    {
        nmea_find_delimiters_scalar(bytes)
    }
}

#[inline]
const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'A'..=b'F' => Some(b - b'A' + 10),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

/// Validates an NMEA-0183 sentence (`$...*HH`) using NEON delimiter scan + NEON XOR checksum.
/// Returns `Some(body_slice)` between `$` and `*` when checksum matches.
pub fn nmea_validate_sentence(sentence: &[u8]) -> Option<&[u8]> {
    let (Some(dollar), Some(star)) = nmea_find_delimiters_neon(sentence) else {
        return None;
    };
    if star <= dollar + 1 || star + 2 >= sentence.len() {
        return None;
    }
    let hi = hex_nibble(sentence[star + 1])?;
    let lo = hex_nibble(sentence[star + 2])?;
    let expected = (hi << 4) | lo;
    let body = &sentence[dollar + 1..star];
    let computed = nmea_checksum_xor_neon(body);
    if computed == expected {
        Some(body)
    } else {
        None
    }
}

/// Formats an NMEA body (without `$` or `*HH`) into `out` as `$body*HH\r\n`.
pub fn nmea_format_with_checksum(body: &[u8], out: &mut [u8]) -> Option<usize> {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let total = 1usize.checked_add(body.len())?.checked_add(5)?;
    if total > out.len() {
        return None;
    }
    let csum = nmea_checksum_xor_neon(body);
    out[0] = b'$';
    out[1..1 + body.len()].copy_from_slice(body);
    let p = 1 + body.len();
    out[p] = b'*';
    out[p + 1] = HEX[(csum >> 4) as usize];
    out[p + 2] = HEX[(csum & 0x0F) as usize];
    out[p + 3] = b'\r';
    out[p + 4] = b'\n';
    Some(total)
}

// ---------------------------------------------------------------------------
// 2. Vectorized Batch SV List Processing (up to 64 SVs)
// ---------------------------------------------------------------------------

pub const SIMD_MAX_SVS: usize = 64;

/// Structure-of-Arrays (SoA) batch representation for NEON float4 SV processing.
#[repr(C, align(16))]
#[derive(Clone, Copy, Debug)]
pub struct SvBatchSoa {
    pub cn0_dbhz: [f32; SIMD_MAX_SVS],
    pub elevation_deg: [f32; SIMD_MAX_SVS],
    pub azimuth_deg: [f32; SIMD_MAX_SVS],
    pub constellation: [u8; SIMD_MAX_SVS],
    pub flags: [u8; SIMD_MAX_SVS],
    pub count: usize,
}

impl Default for SvBatchSoa {
    fn default() -> Self {
        Self {
            cn0_dbhz: [0.0; SIMD_MAX_SVS],
            elevation_deg: [0.0; SIMD_MAX_SVS],
            azimuth_deg: [0.0; SIMD_MAX_SVS],
            constellation: [0; SIMD_MAX_SVS],
            flags: [0; SIMD_MAX_SVS],
            count: 0,
        }
    }
}

/// Output summary produced by batch SV processing.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct SvBatchStats {
    pub total_count: u32,
    pub passed_cn0_count: u32,
    pub used_in_fix_count: u32,
    pub constellation_mask: u32,
    pub passed_sv_bitmask: u64,
    pub min_cn0_dbhz: f32,
    pub max_cn0_dbhz: f32,
    pub mean_cn0_dbhz: f32,
    pub weighted_quality_sum: f32,
}

/// Scalar reference SV batch statistics, C/N0 threshold filter, and constellation bitmask packing.
pub fn sv_batch_process_scalar(batch: &SvBatchSoa, min_cn0_threshold: f32) -> SvBatchStats {
    let n = batch.count.min(SIMD_MAX_SVS);
    if n == 0 {
        return SvBatchStats::default();
    }
    let mut min_cn0 = f32::INFINITY;
    let mut max_cn0 = f32::NEG_INFINITY;
    let mut sum_cn0 = 0.0f32;
    let mut weighted_q = 0.0f32;
    let mut passed = 0u32;
    let mut used = 0u32;
    let mut const_mask = 0u32;
    let mut passed_mask = 0u64;

    const INV_90: f32 = 1.0 / 90.0;

    for i in 0..n {
        let cn0 = batch.cn0_dbhz[i];
        let elev = batch.elevation_deg[i].clamp(0.0, 90.0);
        if cn0 < min_cn0 {
            min_cn0 = cn0;
        }
        if cn0 > max_cn0 {
            max_cn0 = cn0;
        }
        sum_cn0 += cn0;
        weighted_q += cn0 * (0.25 + 0.75 * elev * INV_90);
        if cn0 >= min_cn0_threshold {
            passed += 1;
            passed_mask |= 1u64 << i;
        }
        if (batch.flags[i] & 0x04) != 0 {
            used += 1;
        }
        let c = batch.constellation[i];
        if c < 32 {
            const_mask |= 1u32 << c;
        }
    }

    SvBatchStats {
        total_count: n as u32,
        passed_cn0_count: passed,
        used_in_fix_count: used,
        constellation_mask: const_mask,
        passed_sv_bitmask: passed_mask,
        min_cn0_dbhz: min_cn0,
        max_cn0_dbhz: max_cn0,
        mean_cn0_dbhz: sum_cn0 / (n as f32),
        weighted_quality_sum: weighted_q,
    }
}

/// NEON 128-bit accelerated SV batch processor (`vfmaq_f32` / `vmaxq_f32` / `vminq_f32` / `vcgeq_f32`).
pub fn sv_batch_process_neon(batch: &SvBatchSoa, min_cn0_threshold: f32) -> SvBatchStats {
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    {
        // SAFETY: NEON 128-bit is statically enabled on our cortex-a720 target.
        unsafe { sv_batch_process_aarch64(batch, min_cn0_threshold) }
    }
    #[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
    {
        sv_batch_process_scalar(batch, min_cn0_threshold)
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn sv_batch_process_aarch64(batch: &SvBatchSoa, min_cn0_threshold: f32) -> SvBatchStats {
    use core::arch::aarch64::*;
    let n = batch.count.min(SIMD_MAX_SVS);
    if n == 0 {
        return SvBatchStats::default();
    }

    let v_zero = vdupq_n_f32(0.0);
    let v_90 = vdupq_n_f32(90.0);
    let v_bias = vdupq_n_f32(0.25);
    let v_scale = vdupq_n_f32(0.75 / 90.0);
    let v_thresh = vdupq_n_f32(min_cn0_threshold);

    let mut v_min = vdupq_n_f32(f32::INFINITY);
    let mut v_max = vdupq_n_f32(f32::NEG_INFINITY);
    let mut v_sum = vdupq_n_f32(0.0);
    let mut v_wq = vdupq_n_f32(0.0);

    let mut passed = 0u32;
    let mut passed_mask = 0u64;
    let mut i = 0usize;

    while i + 4 <= n {
        let cn0 = vld1q_f32(batch.cn0_dbhz.as_ptr().add(i));
        let elev_raw = vld1q_f32(batch.elevation_deg.as_ptr().add(i));
        let elev = vminq_f32(vmaxq_f32(elev_raw, v_zero), v_90);

        v_min = vminq_f32(v_min, cn0);
        v_max = vmaxq_f32(v_max, cn0);
        v_sum = vaddq_f32(v_sum, cn0);

        // weight = 0.25 + elev * (0.75 / 90.0); weighted_q += cn0 * weight
        let weight = vfmaq_f32(v_bias, elev, v_scale);
        v_wq = vfmaq_f32(v_wq, cn0, weight);

        let cmp = vcgeq_f32(cn0, v_thresh);
        let lanes: [u32; 4] = core::mem::transmute(cmp);
        for k in 0..4 {
            if lanes[k] != 0 {
                passed += 1;
                passed_mask |= 1u64 << (i + k);
            }
        }
        i += 4;
    }

    let mut min_cn0 = vminvq_f32(v_min);
    let mut max_cn0 = vmaxvq_f32(v_max);
    let mut sum_cn0 = vaddvq_f32(v_sum);
    let mut weighted_q = vaddvq_f32(v_wq);

    const INV_90: f32 = 1.0 / 90.0;
    while i < n {
        let cn0 = batch.cn0_dbhz[i];
        let elev = batch.elevation_deg[i].clamp(0.0, 90.0);
        if cn0 < min_cn0 {
            min_cn0 = cn0;
        }
        if cn0 > max_cn0 {
            max_cn0 = cn0;
        }
        sum_cn0 += cn0;
        weighted_q += cn0 * (0.25 + 0.75 * elev * INV_90);
        if cn0 >= min_cn0_threshold {
            passed += 1;
            passed_mask |= 1u64 << i;
        }
        i += 1;
    }

    let mut used = 0u32;
    let mut const_mask = 0u32;
    for j in 0..n {
        if (batch.flags[j] & 0x04) != 0 {
            used += 1;
        }
        let c = batch.constellation[j];
        if c < 32 {
            const_mask |= 1u32 << c;
        }
    }

    SvBatchStats {
        total_count: n as u32,
        passed_cn0_count: passed,
        used_in_fix_count: used,
        constellation_mask: const_mask,
        passed_sv_bitmask: passed_mask,
        min_cn0_dbhz: min_cn0,
        max_cn0_dbhz: max_cn0,
        mean_cn0_dbhz: sum_cn0 / (n as f32),
        weighted_quality_sum: weighted_q,
    }
}

// ---------------------------------------------------------------------------
// 3. WGS-84 Geodetic <-> ECEF, Vectorized Uncertainty RSS & Doppler Helpers
// ---------------------------------------------------------------------------

/// Converts WGS-84 geodetic `(lat_deg, lon_deg, alt_m)` to ECEF `(x, y, z)` in meters.
#[inline]
pub fn wgs84_geodetic_to_ecef(lat_deg: f64, lon_deg: f64, alt_m: f64) -> [f64; 3] {
    let lat = lat_deg.to_radians();
    let lon = lon_deg.to_radians();
    let (sin_lat, cos_lat) = lat.sin_cos();
    let (sin_lon, cos_lon) = lon.sin_cos();
    let n = WGS84_A / (1.0 - WGS84_E2 * sin_lat * sin_lat).sqrt();
    let x = (n + alt_m) * cos_lat * cos_lon;
    let y = (n + alt_m) * cos_lat * sin_lon;
    let z = (n * (1.0 - WGS84_E2) + alt_m) * sin_lat;
    [x, y, z]
}

/// Scalar reference batch 2D/3D uncertainty RSS: `out[i] = sqrt(a[i]^2 + b[i]^2)`.
pub fn uncertainty_rss_batch_scalar(a: &[f32], b: &[f32], out: &mut [f32]) {
    let n = a.len().min(b.len()).min(out.len());
    for i in 0..n {
        out[i] = (a[i] * a[i] + b[i] * b[i]).sqrt();
    }
}

/// NEON 128-bit accelerated batch uncertainty RSS (`vfmaq_f32` + `vsqrtq_f32`).
pub fn uncertainty_rss_batch_neon(a: &[f32], b: &[f32], out: &mut [f32]) {
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    {
        // SAFETY: NEON 128-bit is statically enabled on our cortex-a720 target.
        unsafe { uncertainty_rss_batch_aarch64(a, b, out) }
    }
    #[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
    {
        uncertainty_rss_batch_scalar(a, b, out)
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn uncertainty_rss_batch_aarch64(a: &[f32], b: &[f32], out: &mut [f32]) {
    use core::arch::aarch64::*;
    let n = a.len().min(b.len()).min(out.len());
    let mut i = 0usize;
    while i + 4 <= n {
        let va = vld1q_f32(a.as_ptr().add(i));
        let vb = vld1q_f32(b.as_ptr().add(i));
        let sum_sq = vfmaq_f32(vmulq_f32(va, va), vb, vb);
        let root = vsqrtq_f32(sum_sq);
        vst1q_f32(out.as_mut_ptr().add(i), root);
        i += 4;
    }
    while i < n {
        out[i] = (a[i] * a[i] + b[i] * b[i]).sqrt();
        i += 1;
    }
}

/// Scalar reference batch Doppler Hz -> pseudorange rate m/s (`-doppler_hz * (c / carrier_hz)`).
pub fn doppler_to_pseudorange_rate_batch_scalar(
    doppler_hz: &[f32],
    carrier_hz: &[f32],
    out_mps: &mut [f32],
) {
    let n = doppler_hz.len().min(carrier_hz.len()).min(out_mps.len());
    let neg_c = -(SPEED_OF_LIGHT_MPS as f32);
    for i in 0..n {
        let f = carrier_hz[i];
        out_mps[i] = if f > 1.0 {
            (doppler_hz[i] * neg_c) / f
        } else {
            0.0
        };
    }
}

/// NEON 128-bit accelerated batch Doppler Hz -> pseudorange rate m/s (`vmulq_f32` + `vdivq_f32`).
pub fn doppler_to_pseudorange_rate_batch_neon(
    doppler_hz: &[f32],
    carrier_hz: &[f32],
    out_mps: &mut [f32],
) {
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    {
        // SAFETY: NEON 128-bit is statically enabled on our cortex-a720 target.
        unsafe { doppler_to_pseudorange_rate_batch_aarch64(doppler_hz, carrier_hz, out_mps) }
    }
    #[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
    {
        doppler_to_pseudorange_rate_batch_scalar(doppler_hz, carrier_hz, out_mps)
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn doppler_to_pseudorange_rate_batch_aarch64(
    doppler_hz: &[f32],
    carrier_hz: &[f32],
    out_mps: &mut [f32],
) {
    use core::arch::aarch64::*;
    let n = doppler_hz.len().min(carrier_hz.len()).min(out_mps.len());
    let v_neg_c = vdupq_n_f32(-(SPEED_OF_LIGHT_MPS as f32));
    let v_one = vdupq_n_f32(1.0);
    let v_zero = vdupq_n_f32(0.0);
    let mut i = 0usize;
    while i + 4 <= n {
        let vd = vld1q_f32(doppler_hz.as_ptr().add(i));
        let vf = vld1q_f32(carrier_hz.as_ptr().add(i));
        let valid = vcgtq_f32(vf, v_one);
        let safe_f = vbslq_f32(valid, vf, v_one);
        let res = vdivq_f32(vmulq_f32(vd, v_neg_c), safe_f);
        let masked = vbslq_f32(valid, res, v_zero);
        vst1q_f32(out_mps.as_mut_ptr().add(i), masked);
        i += 4;
    }
    let neg_c = -(SPEED_OF_LIGHT_MPS as f32);
    while i < n {
        let f = carrier_hz[i];
        out_mps[i] = if f > 1.0 {
            (doppler_hz[i] * neg_c) / f
        } else {
            0.0
        };
        i += 1;
    }
}

/// Computes great-circle Haversine distance in meters between two WGS-84 coordinates.
pub fn wgs84_haversine_distance_m(lat1_deg: f64, lon1_deg: f64, lat2_deg: f64, lon2_deg: f64) -> f64 {
    const MEAN_EARTH_RADIUS_M: f64 = 6_371_008.8;
    let dlat = (lat2_deg - lat1_deg).to_radians();
    let dlon = (lon2_deg - lon1_deg).to_radians();
    let lat1 = lat1_deg.to_radians();
    let lat2 = lat2_deg.to_radians();
    let s1 = (dlat * 0.5).sin();
    let s2 = (dlon * 0.5).sin();
    let a = (s1 * s1 + lat1.cos() * lat2.cos() * s2 * s2).clamp(0.0, 1.0);
    2.0 * MEAN_EARTH_RADIUS_M * a.sqrt().asin()
}
