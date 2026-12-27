// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Bit-exact Qualcomm vendor HCI wire framing, response parsing, ACL patch
//! chunk framing (`0x0EDD`), Powered-Off Finder (`0xFC37`), and LMP Event (`0xFD63`).
//!
//! All framing functions operate on caller-owned stack arrays — zero heap allocations.

use crate::h4_neon::{copy_fast, H4_ACL, H4_CMD};

// ---------------------------------------------------------------------------
// Vendor HCI Opcodes & Sub-Commands (Verified from Stage 1 Ghidra Spec)
// ---------------------------------------------------------------------------

pub const HCI_RESET_OPCODE: u16 = 0x0C03;
pub const HCI_RESET_PAYLOAD: [u8; 3] = [0x03, 0x0C, 0x00];

pub const HCI_VS_EDL_OPCODE: u16 = 0xFC00;
pub const HCI_VS_PRE_SHUTDOWN_OPCODE: u16 = 0xFC08;
pub const HCI_VS_PRE_SHUTDOWN_PAYLOAD: [u8; 3] = [0x08, 0xFC, 0x00];
pub const EDL_PATCH_TLV_REQ_CMD: u8 = 0x1E;
pub const EDL_PATCH_VER_REQ_CMD: u8 = 0x19;
pub const EDL_GET_BUILD_INFO_CMD: u8 = 0x20;
pub const EDL_GET_BOARD_ID_CMD: u8 = 0x23;
pub const EDL_TLV_PATCH_CONFIG_CMD: u8 = 0x28;

pub const HCI_VS_ENH_LOG_OPCODE: u16 = 0xFC17;
pub const ENH_LOG_SUBCMD_SET: u8 = 0x14;
pub const ENH_LOG_SUBCMD_GET_COP_VER: u8 = 0x19;

pub const HCI_VS_GET_ADDON_FEATURES_OPCODE: u16 = 0xFC1D;
pub const HCI_VS_FMD_OPCODE: u16 = 0xFC37;
pub const FMD_SUBCMD_CONFIG: u8 = 0x10;
pub const FMD_SUBCMD_WRITE_EIDS: u8 = 0x11;
pub const FMD_SUBCMD_SET_MODE: u8 = 0x12;

pub const HCI_VS_SET_BAUDRATE_OPCODE: u16 = 0xFC48;

pub const HCI_VS_GET_DBG_INFO_OPCODE: u16 = 0xFD5B;
pub const HCI_VS_BQR_OPCODE: u16 = 0xFD5E;
pub const HCI_VS_LMP_EVENT_OPCODE: u16 = 0xFD63;

/// HCI Event codes.
pub const HCI_EVT_COMMAND_COMPLETE: u8 = 0x0E;
pub const HCI_EVT_COMMAND_STATUS: u8 = 0x0F;
pub const HCI_EVT_HARDWARE_ERROR: u8 = 0x10;
pub const HCI_EVT_VENDOR_SPECIFIC: u8 = 0xFF;

/// Vendor-specific async LMP Event sub-event code (`DataHandler::isBtLmpAsyncEvent`).
pub const VS_EVT_LMP_ASYNC_SUBCODE: u8 = 0xD0;

/// ACL handle used for Orne (WCN7750) fast patch & NVM download (`0x0EDD` LE = `DD 0E`).
pub const ACL_PATCH_HANDLE: u16 = 0x0EDD;
/// Maximum payload bytes per ACL patch frame (`0x3F6` = 1014 bytes).
pub const ACL_PATCH_CHUNK_MAX: usize = 0x03F6;
/// Maximum payload bytes per legacy EDL CMD patch frame (`0xF3` = 243 bytes).
pub const EDL_PATCH_CHUNK_MAX: usize = 0x00F3;

/// Orne `PatchConfigReq` bitmasks (`0xFC00` sub-cmd `0x28`):
/// - ELF rampatch: `0x11` = bit 0 (`SKIP_EVT_VSE_CC`) | bit 4 (`PATCH_THROUGH_ACL`).
/// - NVM binary:   `0x14` = bit 2 (skip NVM intermediate events) | bit 4 (`PATCH_THROUGH_ACL`).
pub const ORNE_ELF_PATCH_CONFIG_ACL_OPT: u32 = 0x0000_0011;
pub const ORNE_NVM_PATCH_CONFIG_ACL_OPT: u32 = 0x0000_0014;

/// Maximum EID keys stored for Powered-Off Finder (`0xFE` = 254 keys × 20 bytes = 5080 bytes).
pub const FMD_MAX_EIDS: usize = 254;
pub const FMD_EID_LEN: usize = 20;
pub const FMD_WRITE_CHUNK_MAX: usize = 0xF9; // 249 bytes per 0xFC37/0x11 HCI cmd

/// Default FMD header (`8:02:01:06:18:16:AA:FE:40` from `GetFmdHeaderDataInfo`).
pub const FMD_DEFAULT_HEADER: [u8; 8] = [0x02, 0x01, 0x06, 0x18, 0x16, 0xAA, 0xFE, 0x40];

// ---------------------------------------------------------------------------
// Bringup Wire Command Builders (Zero-Alloc Fixed Arrays)
// ---------------------------------------------------------------------------

#[inline(always)]
pub const fn cmd_patch_ver_req() -> [u8; 5] {
    [H4_CMD, 0x00, 0xFC, 0x01, EDL_PATCH_VER_REQ_CMD]
}

#[inline(always)]
pub const fn cmd_set_baudrate(baud_code: u8) -> [u8; 5] {
    [H4_CMD, 0x48, 0xFC, 0x01, baud_code]
}

#[inline(always)]
pub const fn cmd_patch_config(cfg: u32) -> [u8; 9] {
    let b = cfg.to_le_bytes();
    [H4_CMD, 0x00, 0xFC, 0x05, EDL_TLV_PATCH_CONFIG_CMD, b[0], b[1], b[2], b[3]]
}

#[inline(always)]
pub const fn cmd_get_board_id() -> [u8; 5] {
    [H4_CMD, 0x00, 0xFC, 0x01, EDL_GET_BOARD_ID_CMD]
}

#[inline(always)]
pub const fn cmd_get_build_info() -> [u8; 5] {
    [H4_CMD, 0x00, 0xFC, 0x01, EDL_GET_BUILD_INFO_CMD]
}

#[inline(always)]
pub const fn cmd_get_addon_features() -> [u8; 4] {
    [H4_CMD, 0x1D, 0xFC, 0x00]
}

#[inline(always)]
pub const fn cmd_enh_controller_log(enable: u8) -> [u8; 6] {
    [H4_CMD, 0x17, 0xFC, 0x02, ENH_LOG_SUBCMD_SET, enable]
}

#[inline(always)]
pub const fn cmd_get_cop_version() -> [u8; 5] {
    [H4_CMD, 0x17, 0xFC, 0x01, ENH_LOG_SUBCMD_GET_COP_VER]
}

#[inline(always)]
pub const fn cmd_hci_reset() -> [u8; 4] {
    [H4_CMD, 0x03, 0x0C, 0x00]
}

/// Qualcomm `HCI_VS_PRE_SHUTDOWN_CMD` (`0xFC08`), sent before IBS sleep and
/// `/dev/btpower` power-off so WCN7750/WCN7850 releases shared combo BT/WLAN
/// coex/PTA and RF front-end resources cleanly.
#[inline(always)]
pub const fn cmd_pre_shutdown() -> [u8; 4] {
    [H4_CMD, 0x08, 0xFC, 0x00]
}

/// Frames an ACL patch download chunk (`[0x02, 0xDD, 0x0E, len_lo, len_hi, payload...]`).
/// Returns total wire length (`5 + payload.len()`).
#[inline]
pub fn frame_acl_patch_chunk(payload: &[u8], out: &mut [u8; 5 + ACL_PATCH_CHUNK_MAX]) -> usize {
    assert!(payload.len() <= ACL_PATCH_CHUNK_MAX);
    let len = payload.len() as u16;
    out[0] = H4_ACL;
    out[1] = (ACL_PATCH_HANDLE & 0xFF) as u8;
    out[2] = (ACL_PATCH_HANDLE >> 8) as u8;
    out[3] = (len & 0xFF) as u8;
    out[4] = (len >> 8) as u8;
    copy_fast(&mut out[5..5 + payload.len()], payload);
    5 + payload.len()
}

/// Frames a legacy EDL HCI command patch chunk (`[0x01, 0x00, 0xFC, len+2, 0x1E, len, payload...]`).
/// Returns total wire length (`6 + payload.len()`).
#[inline]
pub fn frame_edl_patch_chunk(payload: &[u8], out: &mut [u8; 6 + EDL_PATCH_CHUNK_MAX]) -> usize {
    assert!(payload.len() <= EDL_PATCH_CHUNK_MAX);
    let len = payload.len() as u8;
    out[0] = H4_CMD;
    out[1] = 0x00;
    out[2] = 0xFC;
    out[3] = len + 2;
    out[4] = EDL_PATCH_TLV_REQ_CMD;
    out[5] = len;
    copy_fast(&mut out[6..6 + payload.len()], payload);
    6 + payload.len()
}

// ---------------------------------------------------------------------------
// EDL / Bringup Response Parsers
// ---------------------------------------------------------------------------

/// Decoded controller identity from `EDL_PATCH_VER_REQ_CMD` (`0xFC00` / `0x19`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PatchVerInfo {
    pub unified_hci: bool,
    pub product_id: u32,
    pub patch_ver: u16,
    pub rom_ver: u16,
    pub soc_ver: u32,
    pub chipset_ver: u64,
}

/// Parses an HCI event payload (WITHOUT the leading H4 `0x04` indicator!) returned
/// in response to `EDL_PATCH_VER_REQ_CMD`.
///
/// Layout matches `PatchDLManager::ReadHciEvent` & `HandleEdlCmdResEvt` (note that
/// in QTI `param_3[0]` was `0x04`, so all indices here are shifted by `-1`):
/// - Unified (`evt[0] == 0x0E`, opcode `0xFC00` at `evt[3..5]`, sub-cmd `0x19` at `evt[6]`):
///   `product_id @ 8..12`, `patch_ver @ 12..14`, `rom_ver @ 14..16`, `soc_ver @ 16..20` (if `plen != 10`).
/// - Legacy VS (`evt[0] == 0xFF`, `evt[2] == 0x00`, `evt[3] == 0x02|0x19`):
///   `product_id @ 4..8`, `patch_ver @ 8..10`, `rom_ver @ 10..12`, `soc_ver @ 12..16`.
pub fn parse_patch_ver_event(evt: &[u8]) -> Option<PatchVerInfo> {
    if evt.len() < 12 {
        return None;
    }
    let evt_code = evt[0];
    let plen = evt[1];

    if evt_code == HCI_EVT_COMMAND_COMPLETE && evt.len() >= 16 {
        let opcode = u16::from_le_bytes([evt[3], evt[4]]);
        let status = evt[5];
        if opcode != HCI_VS_EDL_OPCODE || status != 0 {
            return None;
        }
        let product_id = u32::from_le_bytes([evt[8], evt[9], evt[10], evt[11]]);
        let patch_ver = u16::from_le_bytes([evt[12], evt[13]]);
        let rom_ver = u16::from_le_bytes([evt[14], evt[15]]);
        let soc_ver = if plen != 10 && evt.len() >= 20 {
            u32::from_le_bytes([evt[16], evt[17], evt[18], evt[19]])
        } else {
            0
        };
        let chipset_ver =
            ((soc_ver as u64) << 32) | (((product_id & 0xFFFF) as u64) << 16) | (rom_ver as u64);
        Some(PatchVerInfo {
            unified_hci: true,
            product_id,
            patch_ver,
            rom_ver,
            soc_ver,
            chipset_ver,
        })
    } else if evt_code == HCI_EVT_VENDOR_SPECIFIC && evt.len() >= 12 {
        let product_id = u32::from_le_bytes([evt[4], evt[5], evt[6], evt[7]]);
        let patch_ver = u16::from_le_bytes([evt[8], evt[9]]);
        let rom_ver = u16::from_le_bytes([evt[10], evt[11]]);
        let soc_ver = if plen != 10 && evt.len() >= 16 {
            u32::from_le_bytes([evt[12], evt[13], evt[14], evt[15]])
        } else {
            0
        };
        let chipset_ver =
            ((soc_ver as u64) << 32) | (((product_id & 0xFFFF) as u64) << 16) | (rom_ver as u64);
        Some(PatchVerInfo {
            unified_hci: false,
            product_id,
            patch_ver,
            rom_ver,
            soc_ver,
            chipset_ver,
        })
    } else {
        None
    }
}

/// Parses Board ID bytes from `EDL_GET_BOARD_ID` response event (without H4 `0x04`).
/// Returns lowercase hex suffix (2 or 4 ASCII chars, e.g., `"21"` or `"0202"`).
pub fn parse_board_id_event(evt: &[u8], unified: bool) -> Option<String> {
    let (len_idx, b0_idx, b1_idx) = if unified { (7, 8, 9) } else { (4, 5, 6) };
    if evt.len() <= b1_idx || evt[len_idx] != 2 {
        return None;
    }
    let b0 = evt[b0_idx];
    let b1 = evt[b1_idx];
    if b0 == 0 {
        Some(format!("{:02x}", b1))
    } else {
        Some(format!("{:02x}{:02x}", b0, b1))
    }
}

/// Parses FW SU build info string from `EDL_GET_BUILD_INFO` response event (without H4 `0x04`).
pub fn parse_build_info_event(evt: &[u8], unified: bool) -> Option<String> {
    let len_idx = if unified { 7 } else { 4 };
    if evt.len() <= len_idx {
        return None;
    }
    let slen = evt[len_idx] as usize;
    let start = len_idx + 1;
    if start + slen > evt.len() {
        return None;
    }
    Some(String::from_utf8_lossy(&evt[start..start + slen]).into_owned())
}

/// Returns `Some(status)` if `evt` (without H4 `0x04`) is a Command Complete for `expected_opcode`.
#[inline]
pub fn match_command_complete(evt: &[u8], expected_opcode: u16) -> Option<u8> {
    if evt.len() >= 6 && evt[0] == HCI_EVT_COMMAND_COMPLETE {
        let op = u16::from_le_bytes([evt[3], evt[4]]);
        if op == expected_opcode {
            return Some(evt[5]);
        }
    }
    None
}

// ---------------------------------------------------------------------------
// IBluetoothLmpEvent (`0xFD63`) Wire Codec (Zero-Alloc)
// ---------------------------------------------------------------------------

/// Builds an HCI command payload (WITHOUT leading H4 `0x01`) for `0xFD63`
/// register (`op=1`) or unregister (`op=2`) LMP event tracing.
///
/// Exact layout from `lmp_event-impl-qti.so`:
/// `[0x63, 0xFD, 0x0E, 0x00, op, bd_addr_lsb[0..6], addr_type, 0x00, mask_u32_le[0..4]]`
#[inline]
pub fn build_lmp_event_hci_cmd(
    register: bool,
    bd_addr_lsb: [u8; 6],
    addr_type: u8,
    event_mask: u32,
) -> [u8; 17] {
    let m = event_mask.to_le_bytes();
    [
        (HCI_VS_LMP_EVENT_OPCODE & 0xFF) as u8,
        (HCI_VS_LMP_EVENT_OPCODE >> 8) as u8,
        0x0E, // param len = 14
        0x00,
        if register { 0x01 } else { 0x02 },
        bd_addr_lsb[0],
        bd_addr_lsb[1],
        bd_addr_lsb[2],
        bd_addr_lsb[3],
        bd_addr_lsb[4],
        bd_addr_lsb[5],
        addr_type,
        0x00,
        m[0],
        m[1],
        m[2],
        m[3],
    ]
}

/// Returns `true` if `evt` (without H4 `0x04`) is Command Status (`0x0F`) for `0xFD63`.
#[inline(always)]
pub fn is_lmp_register_event(evt: &[u8]) -> bool {
    evt.len() >= 6
        && evt[0] == HCI_EVT_COMMAND_STATUS
        && u16::from_le_bytes([evt[4], evt[5]]) == HCI_VS_LMP_EVENT_OPCODE
}

/// Returns `true` if `evt` (without H4 `0x04`) is a Vendor-Specific async LMP event (`0xFF`, sub `0xD0`).
#[inline(always)]
pub fn is_lmp_async_event(evt: &[u8]) -> bool {
    evt.len() >= 3 && evt[0] == HCI_EVT_VENDOR_SPECIFIC && evt[2] == VS_EVT_LMP_ASYNC_SUBCODE
}

/// Decoded async LMP event notification (`0xFF` sub-event `0xD0`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedLmpAsyncEvent {
    pub bt_time_us: i64,
    pub addr_type: u8,
    pub address_lsb: [u8; 6],
    pub direction_rx: bool,
    pub lmp_event_id: u8,
    pub transaction_id: u8,
}

/// Converts raw controller LMP opcode byte to AIDL `LmpEventId` byte (`0xFF -> 0x00`, `0x18 -> 0x01`).
#[inline(always)]
pub const fn convert_lmp_event_id(raw: u8) -> u8 {
    match raw {
        0xFF => 0x00, // UNKNOWN / PING
        0x18 => 0x01, // LMP_ACCEPTED_EXT / SNIFF etc.
        other => other,
    }
}

/// Parses a Qualcomm async LMP event (`[0xFF, plen, 0xD0, ...]` without H4 `0x04`).
pub fn parse_lmp_async_event(evt: &[u8]) -> Option<ParsedLmpAsyncEvent> {
    if !is_lmp_async_event(evt) || evt.len() < 20 {
        return None;
    }
    let mut address_lsb = [0u8; 6];
    address_lsb.copy_from_slice(&evt[3..9]);
    let addr_type = evt[9];
    let direction_rx = evt[10] != 0;
    let lmp_event_id = convert_lmp_event_id(evt[11]);
    let transaction_id = evt[12];
    let bt_time_us = u64::from_le_bytes([
        evt[13], evt[14], evt[15], evt[16],
        evt.get(17).copied().unwrap_or(0),
        evt.get(18).copied().unwrap_or(0),
        evt.get(19).copied().unwrap_or(0),
        0,
    ]) as i64;
    Some(ParsedLmpAsyncEvent {
        bt_time_us,
        addr_type,
        address_lsb,
        direction_rx,
        lmp_event_id,
        transaction_id,
    })
}

// ---------------------------------------------------------------------------
// Powered-Off Finder (`IBluetoothFinder` / FMD `0xFC37`) Wire Codec
// ---------------------------------------------------------------------------

/// FMD advertisement configuration (`GetFmdConfigInfo` defaults).
#[derive(Debug, Clone, Copy)]
pub struct FmdConfig {
    pub adv_interval: u16,   // default 0x0C80 (2000 ms in 0.625 ms units)
    pub timeout_sec: u32,    // default 0x000F9060
    pub tx_power: u8,        // default 0x00
    pub restart_keys: u8,    // default 0x01
    pub per_pkt_key_len: u8, // default 0x14 (20 bytes)
    pub header_len: u8,      // default 8
    pub header: [u8; 20],
}

impl Default for FmdConfig {
    fn default() -> Self {
        let mut header = [0u8; 20];
        header[..8].copy_from_slice(&FMD_DEFAULT_HEADER);
        Self {
            adv_interval: 0x0C80,
            timeout_sec: 0x000F_9060,
            tx_power: 0x00,
            restart_keys: 0x01,
            per_pkt_key_len: FMD_EID_LEN as u8,
            header_len: 8,
            header,
        }
    }
}

/// Builds `HCI_SET_FMD_CONFIG_PARAMS_V2_CMD` (`0xFC37`, sub-cmd `0x10`, WITHOUT leading H4 `0x01`).
/// Returns written length into `out`.
pub fn build_fmd_config_v2_cmd(
    num_keys: u8,
    total_key_bytes: u16,
    cfg: &FmdConfig,
    out: &mut [u8; 40],
) -> usize {
    let hdr_len = (cfg.header_len as usize).min(20);
    let plen = (14 + hdr_len) as u8;
    out[0] = (HCI_VS_FMD_OPCODE & 0xFF) as u8;
    out[1] = (HCI_VS_FMD_OPCODE >> 8) as u8;
    out[2] = plen;
    out[3] = FMD_SUBCMD_CONFIG;
    out[4] = (total_key_bytes & 0xFF) as u8;
    out[5] = (total_key_bytes >> 8) as u8;
    out[6] = num_keys;
    out[7] = (cfg.adv_interval & 0xFF) as u8;
    out[8] = (cfg.adv_interval >> 8) as u8;
    let to = cfg.timeout_sec.to_le_bytes();
    out[9..13].copy_from_slice(&to);
    out[13] = cfg.tx_power;
    out[14] = cfg.restart_keys;
    out[15] = cfg.per_pkt_key_len;
    out[16] = hdr_len as u8;
    out[17..17 + hdr_len].copy_from_slice(&cfg.header[..hdr_len]);
    17 + hdr_len
}

/// Builds `HCI_WRITE_FMD_ADV_DATA_CMD` (`0xFC37`, sub-cmd `0x11`, WITHOUT leading H4 `0x01`).
/// `chunk.len()` MUST be `<= FMD_WRITE_CHUNK_MAX` (249). Returns written length.
pub fn build_fmd_write_eids_cmd(chunk: &[u8], out: &mut [u8; 5 + FMD_WRITE_CHUNK_MAX]) -> usize {
    assert!(chunk.len() <= FMD_WRITE_CHUNK_MAX);
    let clen = chunk.len() as u8;
    out[0] = (HCI_VS_FMD_OPCODE & 0xFF) as u8;
    out[1] = (HCI_VS_FMD_OPCODE >> 8) as u8;
    out[2] = clen + 2;
    out[3] = FMD_SUBCMD_WRITE_EIDS;
    out[4] = clen;
    copy_fast(&mut out[5..5 + chunk.len()], chunk);
    5 + chunk.len()
}

/// Builds `HCI_SET_FMD_MODE_CMD` (`0xFC37`, sub-cmd `0x12`, WITHOUT leading H4 `0x01`).
#[inline(always)]
pub const fn build_fmd_set_mode_cmd(enable: bool) -> [u8; 5] {
    [
        (HCI_VS_FMD_OPCODE & 0xFF) as u8,
        (HCI_VS_FMD_OPCODE >> 8) as u8,
        0x02,
        FMD_SUBCMD_SET_MODE,
        if enable { 0x01 } else { 0x00 },
    ]
}

// ---------------------------------------------------------------------------
// Controller Snoop Helpers (`UartController::SendPacket`)
// ---------------------------------------------------------------------------

/// Checks if an outbound HCI command is `Get_DBG_INFO` (`0xFD5B`, len 3, sub `0x00|0x01`).
#[inline(always)]
pub fn is_get_dbg_info_cmd(cmd: &[u8]) -> bool {
    cmd.len() == 3
        && u16::from_le_bytes([cmd[0], cmd[1]]) == HCI_VS_GET_DBG_INFO_OPCODE
        && (cmd[2] == 0x00 || cmd[2] == 0x01)
}

/// Inspects an outbound BQR command (`0xFD5E`, len 10) for root-inflammation enable/disable.
#[inline(always)]
pub fn parse_bqr_root_inflammation(cmd: &[u8]) -> Option<bool> {
    if cmd.len() == 10 && u16::from_le_bytes([cmd[0], cmd[1]]) == HCI_VS_BQR_OPCODE {
        let bit4 = (cmd[4] & 0x10) != 0;
        if bit4 && cmd[3] == 0x00 {
            return Some(true);
        }
        if !bit4 || cmd[3] == 0x01 {
            return Some(false);
        }
    }
    None
}
