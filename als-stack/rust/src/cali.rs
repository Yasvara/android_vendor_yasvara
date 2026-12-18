// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Zero-alloc `#![no_std]` parser for `/mnt/vendor/persist/sensors/lightSensorCali.json`.
//!
//! Supports both Xiaomi's real Onyx factory schema:
//!   - `"scale_data" : "0.829324"`
//!   - `"data_w" : [ "dbv,clear_leak,ir_leak", ... ]` (up to 32 LUT points on stack)
//! and legacy `"coefs"` / `"scale"` / `"max_brightness"` keys, with zero heap allocation.

pub const MAX_OLED_LUT_POINTS: usize = 32;

#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct YasAlsCali {
    /// TSL2522 dual-segment coefficients:
    ///   [0] = c0_low  (ALS weight, low IR ratio)
    ///   [1] = c1_low  (IR weight,  low IR ratio)
    ///   [2] = dgf_low (device glass factor, low IR ratio)
    ///   [3] = c0_high (ALS weight, high IR ratio)
    ///   [4] = c1_high (IR weight,  high IR ratio)
    ///   [5] = dgf_high(device glass factor, high IR ratio)
    ///   [6] = ir_ratio_thresh
    pub coefs: [f32; 7],
    /// Global factory transmittance scale (e.g. `scale_data` = 0.829324).
    pub scale: f32,
    /// Maximum panel backlight DBV (10926.0 on Onyx O10U AMOLED).
    pub max_brightness: f32,
    /// Fallback OLED leakage at max white brightness (ALS clear counts).
    pub oled_als_max: f32,
    /// Fallback OLED leakage at max white brightness (IR counts).
    pub oled_ir_max: f32,
    /// OLED luminance gamma curve exponent (default 2.2).
    pub oled_gamma: f32,
    /// Factory-calibrated per-DBV white OLED leakage LUT (`panel_Info_cali.data_w`).
    pub oled_lut_dbv: [f32; MAX_OLED_LUT_POINTS],
    pub oled_lut_als: [f32; MAX_OLED_LUT_POINTS],
    pub oled_lut_ir: [f32; MAX_OLED_LUT_POINTS],
    pub oled_lut_len: u8,
    /// 1 if parsed from factory JSON, 0 if using Onyx defaults.
    pub valid: u8,
}

impl YasAlsCali {
    /// Onyx (SM8735 / TSL2522_FB) verified defaults from live device logcat:
    /// `coefs 7, 1.231191, 0.000000, 67.409000, 1.162000, ...` & `MAX_BRIGHTNESS 10926`.
    pub const fn onyx_default() -> Self {
        Self {
            coefs: [1.231191, 0.0, 67.409, 1.162, -0.35, 67.409, 0.55],
            scale: 1.0,
            max_brightness: 10926.0,
            oled_als_max: 2800.0,
            oled_ir_max: 45.0,
            oled_gamma: 2.2,
            oled_lut_dbv: [0.0; MAX_OLED_LUT_POINTS],
            oled_lut_als: [0.0; MAX_OLED_LUT_POINTS],
            oled_lut_ir: [0.0; MAX_OLED_LUT_POINTS],
            oled_lut_len: 0,
            valid: 0,
        }
    }
}

/// Find `needle` in `haystack`, returning the byte index immediately after `needle`.
fn find_after(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    let first = needle[0];
    let limit = haystack.len() - needle.len();
    let mut i = 0usize;

    #[cfg(target_arch = "aarch64")]
    {
        use core::arch::aarch64::{vceqq_u8, vdupq_n_u8, vld1q_u8, vmaxvq_u8};
        // SAFETY: NEON is mandatory on AArch64.
        let vfirst = unsafe { vdupq_n_u8(first) };
        while i + 16 <= limit + 1 {
            // SAFETY: `i + 16 <= limit + 1 <= haystack.len()`.
            let chunk = unsafe { vld1q_u8(haystack.as_ptr().add(i)) };
            let cmp = unsafe { vceqq_u8(chunk, vfirst) };
            if unsafe { vmaxvq_u8(cmp) } == 0 {
                i += 16;
                continue;
            }
            let end = i + 16;
            while i < end {
                if haystack[i] == first && haystack[i..i + needle.len()] == *needle {
                    return Some(i + needle.len());
                }
                i += 1;
            }
        }
    }

    while i <= limit {
        if haystack[i] == first && haystack[i..i + needle.len()] == *needle {
            return Some(i + needle.len());
        }
        i += 1;
    }
    None
}

/// Minimal `#![no_std]` ASCII float parser. Returns `(value, bytes_consumed)`.
fn parse_f32_prefix(s: &[u8]) -> Option<(f32, usize)> {
    let mut i = 0usize;
    while i < s.len() && (s[i] == b' ' || s[i] == b'\t' || s[i] == b'\r' || s[i] == b'\n') {
        i += 1;
    }
    if i >= s.len() {
        return None;
    }
    let mut neg = false;
    if s[i] == b'-' {
        neg = true;
        i += 1;
    } else if s[i] == b'+' {
        i += 1;
    }
    let mut int_part: f64 = 0.0;
    let mut digits = 0usize;
    while i < s.len() && s[i].is_ascii_digit() {
        int_part = int_part * 10.0 + (s[i] - b'0') as f64;
        i += 1;
        digits += 1;
    }
    let mut frac_part: f64 = 0.0;
    let mut frac_div: f64 = 1.0;
    if i < s.len() && s[i] == b'.' {
        i += 1;
        while i < s.len() && s[i].is_ascii_digit() {
            frac_part = frac_part * 10.0 + (s[i] - b'0') as f64;
            frac_div *= 10.0;
            i += 1;
            digits += 1;
        }
    }
    if digits == 0 {
        return None;
    }
    let mut val = int_part + frac_part / frac_div;
    if i < s.len() && (s[i] == b'e' || s[i] == b'E') {
        i += 1;
        let mut exp_neg = false;
        if i < s.len() && s[i] == b'-' {
            exp_neg = true;
            i += 1;
        } else if i < s.len() && s[i] == b'+' {
            i += 1;
        }
        let mut exp: i32 = 0;
        while i < s.len() && s[i].is_ascii_digit() {
            exp = exp.saturating_mul(10).saturating_add((s[i] - b'0') as i32);
            i += 1;
        }
        let mut p = 1.0f64;
        let mut k = 0;
        let clamped = if exp > 38 { 38 } else { exp };
        while k < clamped {
            p *= 10.0;
            k += 1;
        }
        if exp_neg {
            val /= p;
        } else {
            val *= p;
        }
    }
    if neg {
        val = -val;
    }
    Some((val as f32, i))
}

/// Skip whitespace, `:`, and optional opening quote `"`.
fn skip_json_value_prefix(s: &[u8], mut k: usize) -> usize {
    while k < s.len()
        && (s[k] == b' ' || s[k] == b'\t' || s[k] == b'\r' || s[k] == b'\n' || s[k] == b':')
    {
        k += 1;
    }
    if k < s.len() && s[k] == b'"' {
        k += 1;
    }
    k
}

/// Extract up to `out.len()` valid finite numbers from a JSON array starting at/after `start`.
/// Ignores Xiaomi's `-99999.0` sentinel entries.
fn parse_json_array(json: &[u8], start: usize, out: &mut [f32]) -> usize {
    let mut i = start;
    while i < json.len() && json[i] != b'[' {
        i += 1;
    }
    if i >= json.len() {
        return 0;
    }
    i += 1; // skip '['
    let mut count = 0usize;
    while i < json.len() && count < out.len() {
        let b = json[i];
        if b == b']' {
            break;
        }
        if b == b'[' || b == b',' || b == b' ' || b == b'\t' || b == b'\r' || b == b'\n' {
            i += 1;
            continue;
        }
        if let Some((v, consumed)) = parse_f32_prefix(&json[i..]) {
            if v > -90000.0 && v.is_finite() {
                out[count] = v;
                count += 1;
            }
            i += consumed;
        } else {
            i += 1;
        }
    }
    count
}

/// Parse Xiaomi `data_w` array of `"dbv,clear_leak,ir_leak"` CSV strings into fixed LUT arrays.
fn parse_data_w_lut(json: &[u8], start: usize, cali: &mut YasAlsCali) -> u8 {
    let mut i = start;
    while i < json.len() && json[i] != b'[' {
        i += 1;
    }
    if i >= json.len() {
        return 0;
    }
    i += 1; // skip '['

    let mut count = 0usize;
    while i < json.len() && count < MAX_OLED_LUT_POINTS {
        if json[i] == b']' {
            break;
        }
        if json[i] != b'"' {
            i += 1;
            continue;
        }
        i += 1; // skip opening '"'
        let str_start = i;
        while i < json.len() && json[i] != b'"' {
            i += 1;
        }
        let entry = &json[str_start..i];
        if i < json.len() {
            i += 1; // skip closing '"'
        }

        // Parse 3 comma-separated floats: dbv, clear_leak, ir_leak
        if let Some((dbv, c1)) = parse_f32_prefix(entry) {
            let mut p = c1;
            while p < entry.len() && (entry[p] == b',' || entry[p] == b' ') {
                p += 1;
            }
            if let Some((als, c2)) = parse_f32_prefix(&entry[p..]) {
                p += c2;
                while p < entry.len() && (entry[p] == b',' || entry[p] == b' ') {
                    p += 1;
                }
                if let Some((ir, _)) = parse_f32_prefix(&entry[p..]) {
                    if dbv.is_finite() && als.is_finite() && ir.is_finite() && dbv >= 0.0 {
                        cali.oled_lut_dbv[count] = dbv;
                        cali.oled_lut_als[count] = als;
                        cali.oled_lut_ir[count] = ir;
                        count += 1;
                    }
                }
            }
        }
    }
    count as u8
}

/// Parse factory calibration JSON into `YasAlsCali`.
/// Falls back gracefully to `YasAlsCali::onyx_default()` for any missing field.
pub fn parse_cali_json(json: &[u8]) -> YasAlsCali {
    let mut cali = YasAlsCali::onyx_default();
    let mut parsed_any = false;

    // 1. Xiaomi real schema: "scale_data" : "0.829324"
    if let Some(pos) = find_after(json, b"\"scale_data\"") {
        let k = skip_json_value_prefix(json, pos);
        if let Some((v, _)) = parse_f32_prefix(&json[k..]) {
            if v > 0.01 && v < 100.0 {
                cali.scale = v;
                parsed_any = true;
            }
        }
    }

    // 2. Xiaomi real schema: "data_w" : [ "dbv,clear_leak,ir_leak", ... ]
    if let Some(pos) = find_after(json, b"\"data_w\"") {
        let n = parse_data_w_lut(json, pos, &mut cali);
        if n >= 2 {
            cali.oled_lut_len = n;
            parsed_any = true;
        }
    }

    // 3. Optional "coefs" or "coef" array (7 TSL2522 coefficients)
    if let Some(pos) = find_after(json, b"\"coefs\"").or_else(|| find_after(json, b"\"coef\"")) {
        let mut tmp = [0.0f32; 7];
        let n = parse_json_array(json, pos, &mut tmp);
        if n >= 4 {
            let mut k = 0;
            while k < n {
                cali.coefs[k] = tmp[k];
                k += 1;
            }
            parsed_any = true;
        }
    }

    // 4. Optional legacy "scale" (scalar or array[0])
    if !parsed_any {
        if let Some(pos) = find_after(json, b"\"scale\"") {
            let mut k = pos;
            while k < json.len() && (json[k] == b' ' || json[k] == b':') {
                k += 1;
            }
            if k < json.len() && json[k] == b'[' {
                let mut s = [1.0f32; 1];
                if parse_json_array(json, k, &mut s) >= 1 && s[0] > 0.01 && s[0] < 100.0 {
                    cali.scale = s[0];
                    parsed_any = true;
                }
            } else {
                let k2 = skip_json_value_prefix(json, pos);
                if let Some((v, _)) = parse_f32_prefix(&json[k2..]) {
                    if v > 0.01 && v < 100.0 {
                        cali.scale = v;
                        parsed_any = true;
                    }
                }
            }
        }
    }

    // 5. Optional "max_brightness" or "MAX_BRIGHTNESS"
    if let Some(pos) = find_after(json, b"\"max_brightness\"")
        .or_else(|| find_after(json, b"\"MAX_BRIGHTNESS\""))
    {
        let k = skip_json_value_prefix(json, pos);
        if let Some((v, _)) = parse_f32_prefix(&json[k..]) {
            if v >= 255.0 && v <= 65535.0 {
                cali.max_brightness = v;
                parsed_any = true;
            }
        }
    }

    if parsed_any {
        cali.valid = 1;
    }
    cali
}
