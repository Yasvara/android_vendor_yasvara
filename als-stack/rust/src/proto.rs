// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Zero-alloc `#![no_std]` Qualcomm SEE / QSH protobuf encoder.
//!
//! Verified directly from `vendor.xiaomi.sensor.citsensorservice.aidl` + `sns_client.proto`:
//! - `sns_physical_sensor_oem_config`:
//!   - field 1 (`0x08`, varint): `config_type` = `15` (`0x0f`) for `set_lux`, `5` for `set_backlight`
//!   - field 9 (`0x48`, varint): `backlight` (int32)
//!   - field 11 (`0x5d`, fixed32 LE): `lux` (f32)
//! - `sns_client_request_msg`:
//!   - field 1 (`0x0a`, len 18): `sns_std_suid` (`0x09` suid_low:u64 LE, `0x11` suid_high:u64 LE)
//!   - field 2 (`0x15`, fixed32 LE): `msg_id` = `0x800` (`2048` = `SNS_PHYSICAL_SENSOR_OEM_CONFIG`)
//!   - field 3 (`0x1a`, len 4): `suspend_config` (`0x08 0x01` APSS, `0x10 0x01` NO_WAKEUP)
//!   - field 4 (`0x22`, len 9): `sns_std_request` (`0x12 0x07` + 7-byte oem_config)
//!
//! Total encoded size: 42 bytes on stack, zero heap allocation, zero `libprotobuf`.

pub const MAX_QSH_PACKET_LEN: usize = 64;

const SNS_MSGID_OEM_CONFIG: u32 = 0x800; // 2048
const OEM_CFG_SET_BACKLIGHT: u32 = 5;
const OEM_CFG_SET_LUX: u32 = 15;

#[inline]
fn write_varint(buf: &mut [u8], pos: &mut usize, mut val: u32) -> bool {
    loop {
        if *pos >= buf.len() {
            return false;
        }
        if val < 0x80 {
            buf[*pos] = val as u8;
            *pos += 1;
            return true;
        }
        buf[*pos] = ((val & 0x7f) as u8) | 0x80;
        *pos += 1;
        val >>= 7;
    }
}

#[inline]
fn write_bytes(buf: &mut [u8], pos: &mut usize, data: &[u8]) -> bool {
    if *pos + data.len() > buf.len() {
        return false;
    }
    let mut i = 0;
    while i < data.len() {
        buf[*pos + i] = data[i];
        i += 1;
    }
    *pos += data.len();
    true
}

/// Encode a complete `sns_client_request_msg` carrying `sns_physical_sensor_oem_config(set_lux)`.
/// Returns encoded byte length (>0), or 0 if `out` is too small.
pub fn encode_set_lux_request(suid_low: u64, suid_high: u64, lux: f32, out: &mut [u8]) -> usize {
    // 1. Inner payload: sns_physical_sensor_oem_config (7 bytes)
    let mut oem = [0u8; 7];
    oem[0] = 0x08; // field 1, varint
    oem[1] = OEM_CFG_SET_LUX as u8;
    oem[2] = 0x5d; // field 11, fixed32 (f32 LE)
    let lux_bytes = lux.to_le_bytes();
    oem[3] = lux_bytes[0];
    oem[4] = lux_bytes[1];
    oem[5] = lux_bytes[2];
    oem[6] = lux_bytes[3];

    encode_oem_wrapper(suid_low, suid_high, &oem, out)
}

/// Encode a complete `sns_client_request_msg` carrying `sns_physical_sensor_oem_config(set_backlight)`.
/// Returns encoded byte length (>0), or 0 if `out` is too small.
pub fn encode_set_backlight_request(
    suid_low: u64,
    suid_high: u64,
    backlight: u32,
    out: &mut [u8],
) -> usize {
    let mut oem = [0u8; 10];
    let mut n = 0usize;
    oem[n] = 0x08; // field 1, varint
    n += 1;
    oem[n] = OEM_CFG_SET_BACKLIGHT as u8;
    n += 1;
    oem[n] = 0x48; // field 9, varint
    n += 1;
    if !write_varint(&mut oem, &mut n, backlight) {
        return 0;
    }
    encode_oem_wrapper(suid_low, suid_high, &oem[..n], out)
}

fn encode_oem_wrapper(suid_low: u64, suid_high: u64, oem_payload: &[u8], out: &mut [u8]) -> usize {
    let mut pos = 0usize;

    // Field 1: sns_std_suid (18 bytes: 0x09 + 8B low + 0x11 + 8B high)
    if !write_bytes(out, &mut pos, &[0x0a, 18, 0x09]) {
        return 0;
    }
    if !write_bytes(out, &mut pos, &suid_low.to_le_bytes()) {
        return 0;
    }
    if !write_bytes(out, &mut pos, &[0x11]) {
        return 0;
    }
    if !write_bytes(out, &mut pos, &suid_high.to_le_bytes()) {
        return 0;
    }

    // Field 2: required fixed32 msg_id = 0x800 (tag 0x15 + 4 bytes LE)
    if !write_bytes(out, &mut pos, &[0x15]) {
        return 0;
    }
    if !write_bytes(out, &mut pos, &SNS_MSGID_OEM_CONFIG.to_le_bytes()) {
        return 0;
    }

    // Field 3: suspend_config { client_proc_type = APSS(1), delivery_type = NO_WAKEUP(1) }
    if !write_bytes(out, &mut pos, &[0x1a, 4, 0x08, 0x01, 0x10, 0x01]) {
        return 0;
    }

    // Field 4: request (sns_std_request { field 2 payload = oem_payload })
    let std_req_len = 2 + oem_payload.len();
    if !write_bytes(out, &mut pos, &[0x22, std_req_len as u8, 0x12, oem_payload.len() as u8]) {
        return 0;
    }
    if !write_bytes(out, &mut pos, oem_payload) {
        return 0;
    }

    pos
}
