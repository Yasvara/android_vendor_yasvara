// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Pure `#![no_std]` protocol, hex, device-config, and HMAC verification logic
//! for Yasvara's Spec 0 `/vendor/bin/batterysecret` replacement.

use crate::sha256::{ct_eq, hmac_sha256};
use crate::tables::{
    EEA_PRODUCTS, EEA_REGIONS, FG_KEYS, FG_KEY_DEFAULT, PD_KEYS, PD_SEEDS, REAL_TYPES, VDM_STEPS,
    XIAOMI_ADAPTER_SVID,
};

#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct YasBsDeviceConfig {
    pub remove_current_compensation: u8,
    pub reverse_authentication: u8,
    pub fold_panel: u8,
    pub skip_fg_auth: u8,
    pub support_eea_charge: u8,
    pub send_vdm_fe: u8,
    pub is_xuanyuan: u8,
    pub _pad: u8,
    pub fg_key_index: u32,
}

impl Default for YasBsDeviceConfig {
    fn default() -> Self {
        Self {
            remove_current_compensation: 1,
            reverse_authentication: 0,
            fold_panel: 0,
            skip_fg_auth: 0,
            support_eea_charge: 0,
            send_vdm_fe: 0,
            is_xuanyuan: 0,
            _pad: 0,
            fg_key_index: 1,
        }
    }
}

/// Resolves per-device flags matching `project_congig_init()`.
pub fn resolve_device_config(device: &[u8], product_name: &[u8], hwc: &[u8]) -> YasBsDeviceConfig {
    let mut cfg = YasBsDeviceConfig::default();
    let mut check_hwc = true;

    if device == b"miro" {
        cfg.remove_current_compensation = 1;
        cfg.reverse_authentication = 1;
        cfg.fold_panel = 0;
        cfg.fg_key_index = 0;
    } else if device == b"haotian" || device == b"luming" {
        cfg.remove_current_compensation = 1;
        cfg.reverse_authentication = 0;
        cfg.fold_panel = 0;
        cfg.fg_key_index = 1;
        check_hwc = false;
    } else if device == b"dada" || device == b"onyx" || device == b"xuanyuan" {
        cfg.remove_current_compensation = 1;
        cfg.reverse_authentication = 0;
        cfg.fold_panel = 0;
        cfg.fg_key_index = 1;
        if device == b"xuanyuan" {
            cfg.is_xuanyuan = 1;
        }
    } else if device == b"bixi" {
        cfg.remove_current_compensation = 1;
        cfg.reverse_authentication = 0;
        cfg.fold_panel = 1;
        cfg.fg_key_index = 1;
        check_hwc = false;
    } else if device == b"nirvana" {
        cfg.remove_current_compensation = 1;
        cfg.reverse_authentication = 0;
        cfg.fold_panel = 1;
        cfg.fg_key_index = 1;
        check_hwc = false;
    } else if device == b"piano" {
        cfg.remove_current_compensation = 1;
        cfg.reverse_authentication = 0;
        cfg.fold_panel = 1;
        cfg.fg_key_index = 1;
    } else if device == b"yupei" {
        cfg.skip_fg_auth = 1;
    } else if device == b"annibale" {
        cfg.remove_current_compensation = 1;
        cfg.reverse_authentication = 0;
        cfg.fold_panel = 0;
        cfg.fg_key_index = 2;
    } else if device == b"warsaw" {
        cfg.remove_current_compensation = 1;
        cfg.reverse_authentication = 0;
        cfg.fold_panel = 0;
        check_hwc = false;
        if product_name == b"warsaw_y" {
            cfg.fg_key_index = 3;
            cfg.send_vdm_fe = 1;
        } else {
            cfg.fg_key_index = 2;
        }
    } else {
        cfg.remove_current_compensation = 1;
        cfg.reverse_authentication = 0;
        cfg.fold_panel = 0;
        cfg.fg_key_index = 1;
        check_hwc = false;
    }

    if check_hwc && hwc.len() >= 2 && hwc[0] == b'G' && hwc[1] == b'L' {
        cfg.support_eea_charge = 1;
    }
    cfg
}

/// Evaluates EEA model status matching `xm_is_eu_model()`.
/// Returns:
/// - `1`: write `"1\n"` to `is_eu_model`
/// - `0`: write `"0\n"` to `is_eu_model`
/// - `-1`: do not write (e.g. region unset or `"default"`)
pub fn evaluate_eu_model(product_name: &[u8], region_charger: &[u8]) -> i32 {
    let mut i = 0usize;
    while i < EEA_PRODUCTS.len() {
        if product_name == EEA_PRODUCTS[i] {
            return 1;
        }
        i += 1;
    }

    if region_charger.is_empty() || region_charger == b"default" {
        return -1;
    }
    if region_charger.len() >= 2 {
        let code = [region_charger[0], region_charger[1]];
        let mut r = 0usize;
        while r < EEA_REGIONS.len() {
            if code == EEA_REGIONS[r] {
                return 1;
            }
            r += 1;
        }
    }
    0
}

#[inline(always)]
fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub fn hex_encode(src: &[u8], dst: &mut [u8]) -> usize {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let n = src.len();
    if dst.len() < n * 2 {
        return 0;
    }
    let mut i = 0usize;
    while i < n {
        dst[i * 2] = HEX[(src[i] >> 4) as usize];
        dst[i * 2 + 1] = HEX[(src[i] & 0x0f) as usize];
        i += 1;
    }
    n * 2
}

pub fn hex_decode(src: &[u8], dst: &mut [u8]) -> bool {
    let n = dst.len();
    if src.len() < n * 2 {
        return false;
    }
    let mut i = 0usize;
    while i < n {
        let hi = match hex_nibble(src[i * 2]) {
            Some(v) => v,
            None => return false,
        };
        let lo = match hex_nibble(src[i * 2 + 1]) {
            Some(v) => v,
            None => return false,
        };
        dst[i] = (hi << 4) | lo;
        i += 1;
    }
    true
}

/// Maps `/sys/class/qcom-battery/real_type` text to index `0..20` (`0` = `Unknown`).
pub fn parse_real_type(raw: &[u8]) -> u32 {
    let mut len = raw.len();
    while len > 0 && (raw[len - 1] == b'\n' || raw[len - 1] == b'\r' || raw[len - 1] == 0) {
        len -= 1;
    }
    if len == 0 {
        return 0;
    }
    let trimmed = &raw[..len];
    let mut i = 0usize;
    while i < REAL_TYPES.len() {
        let candidate = REAL_TYPES[i];
        if trimmed.len() <= candidate.len() && &candidate[..trimmed.len()] == trimmed {
            return i as u32;
        }
        i += 1;
    }
    0
}

/// Parses 4-char hex SVID from `strategy_pd_auth/adapter_svid` and checks `== 0x2717`.
pub fn is_valid_xiaomi_svid(raw: &[u8]) -> bool {
    let mut svid_bytes = [0u8; 2];
    if !hex_decode(raw, &mut svid_bytes) {
        return false;
    }
    u16::from_be_bytes(svid_bytes) == XIAOMI_ADAPTER_SVID
}

/// Verifies fuel-gauge HMAC-SHA256 digest returned from `strategy_fg/verify_digest`.
pub fn verify_fg_hmac(
    fg_key_index: u32,
    random_32: &[u8; 32],
    bq_digest_hex: &[u8],
    out_expected: &mut [u8; 32],
    out_bq: &mut [u8; 32],
) -> bool {
    if !hex_decode(bq_digest_hex, out_bq) {
        return false;
    }
    let key: &[u8; 32] = if fg_key_index >= 1 && fg_key_index <= 3 {
        &FG_KEYS[(fg_key_index - 1) as usize]
    } else {
        &FG_KEY_DEFAULT
    };
    *out_expected = hmac_sha256(key, random_32);
    ct_eq(out_expected, out_bq)
}

/// Verifies USB-PD adapter HMAC-SHA256 digest returned from UVDM command 5.
///
/// Matches `calc_usbpd_digest()`:
/// - Message is 20 bytes: `[random_16_be || adapter_id_4]`
/// - Key is `PD_KEYS[seed_idx]` (`seed_idx < 10`)
/// - Lower 16 bytes of HMAC-SHA256 are compared against `adapter_auth_hex` (32 hex chars)
/// - Upper 16 bytes of HMAC-SHA256 are written to `out_reverse_16` (for reverse auth cmd 8)
pub fn verify_pd_hmac(
    seed_idx: u32,
    random_16_be: &[u8; 16],
    adapter_id_hex: &[u8],
    adapter_auth_hex: &[u8],
    out_expected_16: &mut [u8; 16],
    out_adapter_16: &mut [u8; 16],
    out_reverse_16: &mut [u8; 16],
) -> bool {
    if seed_idx >= 10 {
        return false;
    }
    let mut adapter_id = [0u8; 4];
    if !hex_decode(adapter_id_hex, &mut adapter_id) {
        return false;
    }
    if !hex_decode(adapter_auth_hex, out_adapter_16) {
        return false;
    }
    let mut msg = [0u8; 20];
    msg[..16].copy_from_slice(random_16_be);
    msg[16..20].copy_from_slice(&adapter_id);

    let digest = hmac_sha256(&PD_KEYS[seed_idx as usize], &msg);
    out_expected_16.copy_from_slice(&digest[..16]);
    out_reverse_16.copy_from_slice(&digest[16..32]);
    ct_eq(out_expected_16, out_adapter_16)
}

/// Returns whether VDM communication step `step_idx` (0..10) should be skipped
/// for the given `YasBsDeviceConfig`.
/// Returns: `0` = execute, `1` = skip, `2` = stop loop (matches `usbpd_conmunication()`).
pub fn vdm_step_action(cfg: &YasBsDeviceConfig, step_idx: u32) -> u32 {
    if step_idx >= VDM_STEPS.len() as u32 {
        return 2;
    }
    if step_idx == 0 && cfg.send_vdm_fe == 0 {
        return 1;
    }
    if cfg.reverse_authentication == 0 {
        if step_idx == 6 || step_idx == 7 {
            return 1;
        }
    } else if step_idx == 9 {
        return 2;
    }
    if step_idx == 8 && cfg.remove_current_compensation == 0 {
        return 1;
    }
    0
}

/// Scans a NUL-separated netlink uevent payload (skipping the initial header string).
/// Returns:
/// - `1` if `POWER_SUPPLY_NAME=usb` is found
/// - `2` if `DATA_ROLE=ufp` is found
/// - `0` otherwise
pub fn parse_uevent_trigger(buf: &[u8]) -> u32 {
    let mut pos = 0usize;
    while pos < buf.len() && buf[pos] != 0 {
        pos += 1;
    }
    while pos < buf.len() {
        pos += 1;
        if pos >= buf.len() {
            break;
        }
        let start = pos;
        while pos < buf.len() && buf[pos] != 0 {
            pos += 1;
        }
        let entry = &buf[start..pos];
        if entry.len() >= 21 && &entry[..21] == b"POWER_SUPPLY_NAME=usb" {
            return 1;
        }
        if entry.len() >= 13 && &entry[..13] == b"DATA_ROLE=ufp" {
            return 2;
        }
    }
    0
}

/// Returns the 16-byte seed for VDM command 4 (`seed_idx % 10`).
pub fn get_pd_seed(seed_idx: u32) -> &'static [u8; 16] {
    &PD_SEEDS[(seed_idx % 10) as usize]
}
