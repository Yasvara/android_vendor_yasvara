// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Verbatim Linux UAPI layout for `/dev/xiaomi-touch` (`uapi/touch/xiaomi_touch.h`).

#![allow(dead_code)]

pub const CMD_DATA_BUF_SIZE: usize = 256;

pub const CMD_SET_CUR_VALUE: u8 = 0;
pub const CMD_GET_CUR_VALUE: u8 = 1;
pub const CMD_GET_DEF_VALUE: u8 = 2;
pub const CMD_GET_MIN_VALUE: u8 = 3;
pub const CMD_GET_MAX_VALUE: u8 = 4;
pub const CMD_GET_MODE_VALUE: u8 = 5;
pub const CMD_RESET_MODE: u8 = 6;
pub const CMD_SET_LONG_VALUE: u8 = 7;
pub const CMD_SET_THP_IC_CUR_VALUE: u8 = 8;
pub const CMD_GET_THP_IC_CUR_VALUE: u8 = 9;
pub const CMD_SET_CMD_FOR_THP: u8 = 10;
pub const CMD_SET_CMD_FOR_DRIVER: u8 = 11;

pub const MODE_GAME: i32 = 0;
pub const MODE_PANEL_ORIENTATION: i32 = 8;
pub const MODE_APP_AREA_INFO: i32 = 1097;
pub const MODE_GAMETURBO_BASE: i32 = 10000;
pub const MODE_GAMETURBO_PACKAGE: i32 = 10100;
pub const MODE_GAMETURBO_GAME_START: i32 = 10101;
pub const MODE_GAMETURBO_FOLLOWUP_LEVEL: i32 = 10102;

// Reserved custom Yasvara THP control modes (non-colliding with stock 0..10102).
pub const MODE_YASVARA_BASE: i32 = 20000;
pub const MODE_YASVARA_MAX: i32 = 20015;
pub const MODE_YASVARA_INTERP_HZ: i32 = 20000;
pub const MODE_YASVARA_PRED_DAMPING: i32 = 20001;
pub const MODE_YASVARA_TELEMETRY_FLAGS: i32 = 20002;
pub const MODE_YASVARA_PROFILE: i32 = 20002;

/// Returns `true` if `mode` falls within the reserved Yasvara THP control range (`20000..=20015`).
pub const fn is_yasvara_mode(mode: i32) -> bool {
    mode >= MODE_YASVARA_BASE && mode <= MODE_YASVARA_MAX
}

/// Validate values for reserved Yasvara THP control modes.
/// Non-Yasvara modes always return `true` so stock Xiaomi modes remain unaffected.
pub const fn validate_yasvara_mode_value(mode: i32, value: i32) -> bool {
    match mode {
        MODE_YASVARA_INTERP_HZ => {
            matches!(value, 0 | 240 | 480 | 720 | 960 | 1000 | 1920 | 3840 | 7680 | 15360)
        }
        MODE_YASVARA_PRED_DAMPING => value >= 0 && value <= 100,
        MODE_YASVARA_PROFILE => value >= 0 && value <= 2,
        m if is_yasvara_mode(m) => value >= 0,
        _ => true,
    }
}

/// Return `(default, min, max)` bounds for reserved Yasvara THP control modes.
pub const fn yasvara_mode_bounds(mode: i32) -> Option<(i32, i32, i32)> {
    match mode {
        MODE_YASVARA_INTERP_HZ => Some((0, 0, 15360)),
        MODE_YASVARA_PRED_DAMPING => Some((50, 0, 100)),
        MODE_YASVARA_PROFILE => Some((0, 0, 2)),
        m if is_yasvara_mode(m) => Some((0, 0, i32::MAX)),
        _ => None,
    }
}

/// Exact C ABI match for `common_data_t` in `uapi/touch/xiaomi_touch.h`.
///
/// Layout (aarch64 / x86_64 LP64):
/// - `touch_id`: offset 0 (1B)
/// - `cmd`:      offset 1 (1B)
/// - `mode`:     offset 2 (2B)
/// - `data_len`: offset 4 (2B)
/// - implicit pad: offset 6 (2B)
/// - `data_buf`: offset 8 (1024B)
///
/// Total size: 1032 bytes.
#[repr(C)]
#[derive(Copy, Clone)]
pub struct CommonData {
    pub touch_id: i8,
    pub cmd: u8,
    pub mode: u16,
    pub data_len: u16,
    pub data_buf: [i32; CMD_DATA_BUF_SIZE],
}

impl CommonData {
    pub const fn zeroed() -> Self {
        Self {
            touch_id: 0,
            cmd: 0,
            mode: 0,
            data_len: 0,
            data_buf: [0; CMD_DATA_BUF_SIZE],
        }
    }
}

/// Validate and build a single-argument `common_data_t` request.
pub fn build_common_req(
    touch_id: i32,
    cmd: u8,
    mode: i32,
    value: i32,
) -> Result<CommonData, i32> {
    if !(0..=127).contains(&touch_id) || !(0..=u16::MAX as i32).contains(&mode) {
        return Err(-22); // -EINVAL
    }
    if cmd > CMD_SET_CMD_FOR_DRIVER {
        return Err(-22);
    }

    let mut req = CommonData::zeroed();
    req.touch_id = touch_id as i8;
    req.cmd = cmd;
    req.mode = mode as u16;
    req.data_len = 1;
    req.data_buf[0] = value;
    Ok(req)
}

/// Validate and build a `SET_LONG_VALUE` `common_data_t` request.
pub fn build_long_req(
    touch_id: i32,
    mode: i32,
    declared_len: i32,
    values: &[i32],
) -> Result<CommonData, i32> {
    if !(0..=127).contains(&touch_id) || !(0..=u16::MAX as i32).contains(&mode) {
        return Err(-22);
    }
    if declared_len < 0 {
        return Err(-22);
    }

    let count = (declared_len as usize)
        .min(values.len())
        .min(CMD_DATA_BUF_SIZE);

    let mut req = CommonData::zeroed();
    req.touch_id = touch_id as i8;
    req.cmd = CMD_SET_LONG_VALUE;
    req.mode = mode as u16;
    req.data_len = count as u16;
    let mut i = 0;
    while i < count {
        req.data_buf[i] = values[i];
        i += 1;
    }
    Ok(req)
}

/// Extract the returned `data_buf` slice length from a `GET_MODE_VALUE` response.
pub fn extract_mode_values(resp: &CommonData, out: &mut [i32]) -> usize {
    let valid = (resp.data_len as usize)
        .min(CMD_DATA_BUF_SIZE)
        .min(out.len());
    let mut i = 0;
    while i < valid {
        out[i] = resp.data_buf[i];
        i += 1;
    }
    valid
}
