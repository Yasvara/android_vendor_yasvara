//! Extended QMI codecs (`no_std` + `alloc`) for:
//! 1. SIM PIN/PUK/Facility Lock (`QMI_UIM 0x000B`: `0x0025`, `0x0026`, `0x0027`, `0x0028`, `0x0036`, `0x0037`)
//! 2. SIM Logical Channel APDU & EAP-SIM/AKA Auth (`QMI_UIM 0x000B`: `0x003F`, `0x003B`, `0x0034`)
//! 3. SIM Phonebook (`QMI_PBM 0x000C`: `0x0003..0x0006`) & STK (`QMI_CAT 0x000A`: `0x0022`, `0x0024`)
//! 4. CS Voice Supplementary Services & Call End Reason (`QMI_VOICE 0x0009`: `0x0033`, `0x0035..0x0039`)

use alloc::string::String;
use alloc::vec::Vec;

use crate::modem_sim::{UIM_SESSION_GW_PRI, UIM_SESSION_GW_SEC};
use crate::qmi_codecs::{
    find_tlv, parse_qmi_result, TlvBuilder, QMI_CAT_SEND_ENVELOPE_CMD, QMI_CAT_SEND_TR,
    QMI_ERR_MALFORMED_MSG, QMI_PBM_DELETE_RECORD, QMI_PBM_GET_ALL_PB_CAPABILITIES,
    QMI_PBM_READ_RECORDS, QMI_PBM_WRITE_RECORD, QMI_RESULT_SUCCESS, QMI_UIM_AUTHENTICATE,
    QMI_UIM_CHANGE_PIN, QMI_UIM_GET_SERVICE_STATUS, QMI_UIM_LOGICAL_CHANNEL, QMI_UIM_SEND_APDU,
    QMI_UIM_SET_SERVICE_STATUS, QMI_UIM_UNBLOCK_PIN, QMI_VOICE_GET_CALL_BARRING,
    QMI_VOICE_GET_CALL_FORWARDING, QMI_VOICE_GET_CALL_WAITING, QMI_VOICE_GET_CLIP,
    QMI_VOICE_GET_CLIR, QMI_VOICE_SET_SUPS_SERVICE,
};

// ---------------------------------------------------------------------------
// Minimal `no_std` Base64 Codec (RFC 4648) for `requestIccSimAuthentication`
// ---------------------------------------------------------------------------

const B64_TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Encode raw bytes into standard RFC 4648 Base64 with `=` padding.
pub fn base64_encode(data: &[u8]) -> String {
    if data.is_empty() {
        return String::new();
    }
    let mut out = Vec::with_capacity(data.len().div_ceil(3) * 4);
    let mut i = 0usize;
    while i < data.len() {
        let b0 = data[i];
        let b1 = if i + 1 < data.len() { data[i + 1] } else { 0 };
        let b2 = if i + 2 < data.len() { data[i + 2] } else { 0 };

        out.push(B64_TABLE[(b0 >> 2) as usize]);
        out.push(B64_TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize]);
        if i + 1 < data.len() {
            out.push(B64_TABLE[(((b1 & 0x0F) << 2) | (b2 >> 6)) as usize]);
        } else {
            out.push(b'=');
        }
        if i + 2 < data.len() {
            out.push(B64_TABLE[(b2 & 0x3F) as usize]);
        } else {
            out.push(b'=');
        }
        i += 3;
    }
    // SAFETY: B64_TABLE and '=' are pure ASCII.
    unsafe { String::from_utf8_unchecked(out) }
}

#[inline]
fn b64_val(c: u8) -> Option<u8> {
    match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'+' | b'-' => Some(62),
        b'/' | b'_' => Some(63),
        _ => None,
    }
}

/// Decode standard or URL-safe Base64 (ignoring ASCII whitespace).
pub fn base64_decode(input: &str) -> Option<Vec<u8>> {
    let mut vals = Vec::with_capacity(input.len());
    for &b in input.as_bytes() {
        if b.is_ascii_whitespace() {
            continue;
        }
        if b == b'=' {
            break;
        }
        vals.push(b64_val(b)?);
    }
    if vals.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity((vals.len() * 3) / 4);
    let mut i = 0usize;
    while i + 1 < vals.len() {
        let v0 = vals[i];
        let v1 = vals[i + 1];
        out.push((v0 << 2) | (v1 >> 4));
        if i + 2 < vals.len() {
            let v2 = vals[i + 2];
            out.push((v1 << 4) | (v2 >> 2));
            if i + 3 < vals.len() {
                let v3 = vals[i + 3];
                out.push((v2 << 6) | v3);
            }
        }
        i += 4;
    }
    Some(out)
}

// ---------------------------------------------------------------------------
// Internal UIM Session TLV Helper
// ---------------------------------------------------------------------------

fn push_uim_session_tlv(b: &mut TlvBuilder, slot: usize, aid: &[u8]) {
    // Per SM8735 libqcrilNr.so (`qcril_uim_request_isim_authenticate`):
    // ISIM AID (3GPP TS 31.103: A0 00 00 00 87 10 04 ...) is a non-provisioning
    // application and must use NON_PROVISIONING_SLOT_1 (0x04) / SLOT_2 (0x05),
    // not GW_PRI (0x00) / GW_SEC (0x02).
    const ISIM_AID_PREFIX: &[u8] = &[0xA0, 0x00, 0x00, 0x00, 0x87, 0x10, 0x04];
    let is_isim = aid.len() >= ISIM_AID_PREFIX.len() && &aid[..ISIM_AID_PREFIX.len()] == ISIM_AID_PREFIX;
    let session_type = if is_isim {
        if slot == 0 {
            0x04 // UIM_SESSION_NON_PROVISIONING_SLOT_1
        } else {
            0x05 // UIM_SESSION_NON_PROVISIONING_SLOT_2
        }
    } else if slot == 0 {
        UIM_SESSION_GW_PRI
    } else {
        UIM_SESSION_GW_SEC
    };
    let aid_len = aid.len().min(u8::MAX as usize) as u8;
    let mut val = Vec::with_capacity(2 + aid_len as usize);
    val.push(session_type);
    val.push(aid_len);
    val.extend_from_slice(&aid[..aid_len as usize]);
    b.push_raw(0x01, &val);
}

#[inline]
fn read_u16_le(slice: &[u8], offset: usize) -> Option<u16> {
    let end = offset.checked_add(2)?;
    if end > slice.len() {
        return None;
    }
    Some(u16::from_le_bytes([slice[offset], slice[offset + 1]]))
}

// ---------------------------------------------------------------------------
// Gap 1: SIM PIN / PUK / Facility Lock (`QMI_UIM 0x000B`)
// ---------------------------------------------------------------------------

/// Decoded result of a QMI UIM PIN/PUK operation (`0x0025`..`0x0028`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UimPinOpResult {
    pub qmi_error: u16,
    pub verify_retries_left: i32,
    pub unblock_retries_left: i32,
}

/// Encode `QMI_UIM_UNBLOCK_PIN` (`0x0027`) request.
pub fn encode_uim_unblock_pin(
    txn: u16,
    slot: usize,
    aid: &[u8],
    pin_id: u8,
    puk: &str,
    new_pin: &str,
) -> Vec<u8> {
    let puk_b = puk.as_bytes();
    let pin_b = new_pin.as_bytes();
    let puk_len = puk_b.len().min(u8::MAX as usize) as u8;
    let pin_len = pin_b.len().min(u8::MAX as usize) as u8;

    let mut b = TlvBuilder::new_request(txn, QMI_UIM_UNBLOCK_PIN, 24 + puk_b.len() + pin_b.len());
    push_uim_session_tlv(&mut b, slot, aid);
    let mut tlv = Vec::with_capacity(3 + puk_len as usize + pin_len as usize);
    tlv.push(pin_id);
    tlv.push(puk_len);
    tlv.extend_from_slice(&puk_b[..puk_len as usize]);
    tlv.push(pin_len);
    tlv.extend_from_slice(&pin_b[..pin_len as usize]);
    b.push_raw(0x02, &tlv);
    b.finish()
}

/// Encode `QMI_UIM_CHANGE_PIN` (`0x0028`) request.
pub fn encode_uim_change_pin(
    txn: u16,
    slot: usize,
    aid: &[u8],
    pin_id: u8,
    old_pin: &str,
    new_pin: &str,
) -> Vec<u8> {
    let old_b = old_pin.as_bytes();
    let new_b = new_pin.as_bytes();
    let old_len = old_b.len().min(u8::MAX as usize) as u8;
    let new_len = new_b.len().min(u8::MAX as usize) as u8;

    let mut b = TlvBuilder::new_request(txn, QMI_UIM_CHANGE_PIN, 24 + old_b.len() + new_b.len());
    push_uim_session_tlv(&mut b, slot, aid);
    let mut tlv = Vec::with_capacity(3 + old_len as usize + new_len as usize);
    tlv.push(pin_id);
    tlv.push(old_len);
    tlv.extend_from_slice(&old_b[..old_len as usize]);
    tlv.push(new_len);
    tlv.extend_from_slice(&new_b[..new_len as usize]);
    b.push_raw(0x02, &tlv);
    b.finish()
}

/// Decode `QMI_UIM` PIN/PUK response (`0x0025`..`0x0028`).
pub fn decode_uim_pin_result(payload: &[u8]) -> UimPinOpResult {
    let qmi_error = match parse_qmi_result(payload) {
        Some((QMI_RESULT_SUCCESS, _)) => 0,
        Some((_, err)) => err,
        None => QMI_ERR_MALFORMED_MSG,
    };
    let (verify_retries_left, unblock_retries_left) = match find_tlv(payload, 0x10) {
        Some(v) if v.len() >= 2 => (i32::from(v[0]), i32::from(v[1])),
        _ => (-1, -1),
    };
    UimPinOpResult {
        qmi_error,
        verify_retries_left,
        unblock_retries_left,
    }
}

/// Encode `QMI_UIM_GET_SERVICE_STATUS` (`0x0037`) request (`mask = 0x01` for FDN).
pub fn encode_uim_get_service_status(txn: u16, slot: usize, aid: &[u8], mask: u32) -> Vec<u8> {
    let mut b = TlvBuilder::new_request(txn, QMI_UIM_GET_SERVICE_STATUS, 24);
    push_uim_session_tlv(&mut b, slot, aid);
    b.push_u32(0x10, mask);
    b.finish()
}

/// Decode `fdn_status` from `QMI_UIM_GET_SERVICE_STATUS` (`0x0037`) `TLV 0x10`.
/// Returns `Some(0 = not available, 1 = disabled, 2 = enabled)`.
pub fn decode_uim_fdn_status(payload: &[u8]) -> Option<u8> {
    let (res, _) = parse_qmi_result(payload)?;
    if res != QMI_RESULT_SUCCESS {
        return None;
    }
    find_tlv(payload, 0x10)?.first().copied()
}

/// Encode `QMI_UIM_SET_SERVICE_STATUS` (`0x0036`) request to enable/disable FDN (`TLV 0x10`).
pub fn encode_uim_set_service_status(
    txn: u16,
    slot: usize,
    aid: &[u8],
    fdn_enable: bool,
) -> Vec<u8> {
    let mut b = TlvBuilder::new_request(txn, QMI_UIM_SET_SERVICE_STATUS, 24);
    push_uim_session_tlv(&mut b, slot, aid);
    b.push_u8(0x10, u8::from(fdn_enable));
    b.finish()
}

// ---------------------------------------------------------------------------
// Gap 2: Logical Channel APDU & EAP-SIM/AKA Auth (`QMI_UIM 0x000B`)
// ---------------------------------------------------------------------------

/// Decoded response from `QMI_UIM_LOGICAL_CHANNEL` (`0x003F`) open.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UimLogicalChannelResp {
    pub qmi_error: u16,
    pub channel_id: u8,
    pub sw1: u8,
    pub sw2: u8,
    pub select_response: Vec<u8>,
}

/// Encode `QMI_UIM_LOGICAL_CHANNEL` (`0x003F`) OPEN request.
/// Verified live on SM8735: `TLV 0x01 = [slot_1based]`, `TLV 0x10 = [aid_len, aid...]`,
/// optional `TLV 0x12 = [fci_enum]` when `p2 >= 0`.
pub fn encode_uim_open_logical_channel(txn: u16, slot: usize, aid: &[u8], p2: i32) -> Vec<u8> {
    let mut b = TlvBuilder::new_request(txn, QMI_UIM_LOGICAL_CHANNEL, 16 + aid.len());
    b.push_u8(0x01, (slot as u8).saturating_add(1));
    if !aid.is_empty() {
        let len = aid.len().min(u8::MAX as usize) as u8;
        let mut tlv = Vec::with_capacity(1 + len as usize);
        tlv.push(len);
        tlv.extend_from_slice(&aid[..len as usize]);
        b.push_raw(0x10, &tlv);
    }
    if p2 >= 0 {
        // Map ISO 7816-4 P2 FCI bits to QMI UIM `file_control_information_enum_v01`:
        // 0x00 -> 0 (NO_DATA? Actually 0=NO_DATA, 1=FCP, 2=FCI, 3=FMD, 4=FCI_WITH_INTERFACES).
        // Per QMI UIM spec: 0=NO_DATA (0x0C), 1=FCP (0x04), 2=FCI (0x00), 3=FMD (0x08).
        let fci = match p2 & 0x0C {
            0x00 => 2u8,
            0x04 => 1u8,
            0x08 => 3u8,
            0x0C => 0u8,
            _ => 1u8,
        };
        b.push_u8(0x12, fci);
    }
    b.finish()
}

/// Encode `QMI_UIM_LOGICAL_CHANNEL` (`0x003F`) CLOSE request.
/// Verified live on SM8735: `TLV 0x01 = [slot_1based]`, `TLV 0x11 = [channel_id]`.
pub fn encode_uim_close_logical_channel(txn: u16, slot: usize, channel_id: u8) -> Vec<u8> {
    let mut b = TlvBuilder::new_request(txn, QMI_UIM_LOGICAL_CHANNEL, 12);
    b.push_u8(0x01, (slot as u8).saturating_add(1));
    b.push_u8(0x11, channel_id);
    b.finish()
}

/// Decode `QMI_UIM_LOGICAL_CHANNEL` (`0x003F`) OPEN response.
/// Verified live on SM8735:
/// - `TLV 0x10`: `channel_id: u8`
/// - `TLV 0x11`: `card_result: [sw1, sw2]`
/// - `TLV 0x12`: `select_response: [len: u8, bytes...]`
pub fn decode_uim_open_logical_channel(payload: &[u8]) -> UimLogicalChannelResp {
    let qmi_error = match parse_qmi_result(payload) {
        Some((QMI_RESULT_SUCCESS, _)) => 0,
        Some((_, err)) => err,
        None => QMI_ERR_MALFORMED_MSG,
    };
    let channel_id = find_tlv(payload, 0x10)
        .and_then(|v| v.first().copied())
        .unwrap_or(0);
    let (sw1, sw2) = find_tlv(payload, 0x11)
        .filter(|v| v.len() >= 2)
        .map(|v| (v[0], v[1]))
        .unwrap_or((if qmi_error == 0 { 0x90 } else { 0x6F }, 0x00));
    let mut select_response = Vec::new();
    if let Some(v) = find_tlv(payload, 0x12) {
        if let Some(&n) = v.first() {
            let take = (n as usize).min(v.len().saturating_sub(1));
            select_response.extend_from_slice(&v[1..1 + take]);
        }
    }
    // Android `IRadioSimResponse.iccOpenLogicalChannelResponse` expects SW1, SW2
    // appended at the end of `selectResponse`.
    select_response.push(sw1);
    select_response.push(sw2);
    UimLogicalChannelResp {
        qmi_error,
        channel_id,
        sw1,
        sw2,
        select_response,
    }
}

/// Assemble an ISO 7816-4 command APDU from Android `SimApdu` fields.
pub fn assemble_iso7816_apdu(cla: u8, ins: u8, p1: u8, p2: u8, p3: i32, data: &[u8]) -> Vec<u8> {
    let mut apdu = Vec::with_capacity(5 + data.len());
    apdu.push(cla);
    apdu.push(ins);
    apdu.push(p1);
    apdu.push(p2);
    if !data.is_empty() {
        let lc = if p3 >= 0 { p3 as u8 } else { data.len().min(255) as u8 };
        apdu.push(lc);
        apdu.extend_from_slice(data);
    } else if p3 >= 0 {
        apdu.push(p3 as u8);
    }
    apdu
}

/// Encode `QMI_UIM_SEND_APDU` (`0x003B`) request.
pub fn encode_uim_send_apdu(
    txn: u16,
    slot: usize,
    channel_id: Option<u8>,
    apdu: &[u8],
) -> Vec<u8> {
    let apdu_len = apdu.len().min(u16::MAX as usize) as u16;
    let mut b = TlvBuilder::new_request(txn, QMI_UIM_SEND_APDU, 16 + apdu_len as usize);
    b.push_u8(0x01, (slot as u8).saturating_add(1));
    let mut tlv = Vec::with_capacity(2 + apdu_len as usize);
    tlv.extend_from_slice(&apdu_len.to_le_bytes());
    tlv.extend_from_slice(&apdu[..apdu_len as usize]);
    b.push_raw(0x02, &tlv);
    if let Some(ch) = channel_id {
        if ch > 0 {
            b.push_u8(0x10, ch);
        }
    }
    b.finish()
}

/// Decoded APDU / Authentication / STK Envelope response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UimApduResp {
    pub qmi_error: u16,
    pub sw1: u8,
    pub sw2: u8,
    pub data: Vec<u8>,
}

/// Decode `QMI_UIM_SEND_APDU` (`0x003B`) response.
/// `TLV 0x10 = [len: u16 LE, raw_apdu_response...]` where last 2 bytes are `[sw1, sw2]`.
pub fn decode_uim_send_apdu(payload: &[u8]) -> UimApduResp {
    let qmi_error = match parse_qmi_result(payload) {
        Some((QMI_RESULT_SUCCESS, _)) => 0,
        Some((_, err)) => err,
        None => QMI_ERR_MALFORMED_MSG,
    };
    if let Some(v) = find_tlv(payload, 0x10) {
        if let Some(n) = read_u16_le(v, 0) {
            let take = (n as usize).min(v.len().saturating_sub(2));
            let raw = &v[2..2 + take];
            if raw.len() >= 2 {
                let sw1 = raw[raw.len() - 2];
                let sw2 = raw[raw.len() - 1];
                let data = raw[..raw.len() - 2].to_vec();
                return UimApduResp {
                    qmi_error,
                    sw1,
                    sw2,
                    data,
                };
            }
        }
    }
    UimApduResp {
        qmi_error,
        sw1: if qmi_error == 0 { 0x90 } else { 0x6F },
        sw2: 0x00,
        data: Vec::new(),
    }
}

/// Map Android `TelephonyManager.AUTHTYPE_*` (`authContext`) to QMI UIM `auth_context_enum`.
#[inline]
pub fn map_android_auth_context(auth_context: i32) -> u8 {
    match auth_context {
        128 => 0x00, // AUTHTYPE_EAP_SIM -> UIM_AUTH_CONTEXT_RUN_GSM_ALGO
        129 => 0x03, // AUTHTYPE_EAP_AKA -> UIM_AUTH_CONTEXT_3G_SECURITY
        132 => 0x05, // GBA_BOOTSTRAP
        133 => 0x06, // GBA_NAF_DERIVATION
        _ => 0x03,   // Default 3G/USIM AKA security context
    }
}

/// Encode `QMI_UIM_AUTHENTICATE` (`0x0034`) request.
pub fn encode_uim_authenticate(
    txn: u16,
    slot: usize,
    aid: &[u8],
    auth_context: i32,
    auth_data: &[u8],
) -> Vec<u8> {
    let data_len = auth_data.len().min(u16::MAX as usize) as u16;
    let mut b = TlvBuilder::new_request(txn, QMI_UIM_AUTHENTICATE, 24 + data_len as usize);
    push_uim_session_tlv(&mut b, slot, aid);
    let mut tlv = Vec::with_capacity(3 + data_len as usize);
    tlv.push(map_android_auth_context(auth_context));
    tlv.extend_from_slice(&data_len.to_le_bytes());
    tlv.extend_from_slice(&auth_data[..data_len as usize]);
    b.push_raw(0x02, &tlv);
    b.finish()
}

/// Decode `QMI_UIM_AUTHENTICATE` (`0x0034`) response (`TLV 0x10` SW1/SW2, `TLV 0x11` content).
pub fn decode_uim_authenticate(payload: &[u8]) -> UimApduResp {
    let qmi_error = match parse_qmi_result(payload) {
        Some((QMI_RESULT_SUCCESS, _)) => 0,
        Some((_, err)) => err,
        None => QMI_ERR_MALFORMED_MSG,
    };
    let (sw1, sw2) = find_tlv(payload, 0x10)
        .filter(|v| v.len() >= 2)
        .map(|v| (v[0], v[1]))
        .unwrap_or((if qmi_error == 0 { 0x90 } else { 0x6F }, 0x00));
    let data = find_tlv(payload, 0x11)
        .and_then(|v| {
            let n = read_u16_le(v, 0)? as usize;
            let take = n.min(v.len().saturating_sub(2));
            Some(v[2..2 + take].to_vec())
        })
        .unwrap_or_default();
    UimApduResp {
        qmi_error,
        sw1,
        sw2,
        data,
    }
}

// ---------------------------------------------------------------------------
// Gap 3: SIM Phonebook (`QMI_PBM 0x000C`) & SIM Toolkit / STK (`QMI_CAT 0x000A`)
// ---------------------------------------------------------------------------

pub const PBM_SESSION_GW_PRI: u8 = 0x00;
pub const PBM_SESSION_GW_SEC: u8 = 0x02;
pub const PBM_SESSION_GLOBAL_SLOT1: u8 = 0x06;
pub const PBM_SESSION_GLOBAL_SLOT2: u8 = 0x07;
pub const PBM_PB_TYPE_ADN: u16 = 0x0001;

/// Decoded SIM phonebook capacity for a slot (`QMI_PBM_GET_ALL_PB_CAPABILITIES 0x0003`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PbmCapacity {
    pub session_type: u8,
    pub max_adn: i32,
    pub used_adn: i32,
    pub max_email: i32,
    pub used_email: i32,
    pub max_anr: i32,
    pub used_anr: i32,
    pub max_name_len: i32,
    pub max_number_len: i32,
    pub max_email_len: i32,
    pub max_anr_len: i32,
}

/// Single SIM ADN phonebook record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PbmRecord {
    pub record_id: i32,
    pub name: String,
    pub number: String,
}

/// Encode `QMI_PBM_GET_ALL_PB_CAPABILITIES` (`0x0003`) request.
pub fn encode_pbm_get_all_pb_capabilities(txn: u16) -> Vec<u8> {
    TlvBuilder::new_request(txn, QMI_PBM_GET_ALL_PB_CAPABILITIES, 0).finish()
}

/// Decode `QMI_PBM_GET_ALL_PB_CAPABILITIES` (`0x0003`) response for `slot` (`0` or `1`).
///
/// Verified live against SM8735 `TLV 0x10` wire layout:
/// `u8 session_count`, then per session:
/// `u8 session_type`, `u8 pb_count`, then per pb (8 bytes):
/// `u16 pb_type`, `u16 used_records`, `u16 max_records`, `u8 max_num_len`, `u8 max_name_len`.
pub fn decode_pbm_all_capabilities(payload: &[u8], slot: usize) -> Option<PbmCapacity> {
    let (res, _) = parse_qmi_result(payload)?;
    if res != QMI_RESULT_SUCCESS {
        return None;
    }
    let tlv = find_tlv(payload, 0x10)?;
    if tlv.is_empty() {
        return None;
    }

    let target_sessions = if slot == 0 {
        [PBM_SESSION_GLOBAL_SLOT1, PBM_SESSION_GW_PRI]
    } else {
        [PBM_SESSION_GLOBAL_SLOT2, PBM_SESSION_GW_SEC]
    };

    let session_count = tlv[0] as usize;
    let mut off = 1usize;
    let mut best: Option<PbmCapacity> = None;

    for _ in 0..session_count {
        if off + 2 > tlv.len() {
            break;
        }
        let session_type = tlv[off];
        let pb_count = tlv[off + 1] as usize;
        off += 2;
        for _ in 0..pb_count {
            if off + 8 > tlv.len() {
                break;
            }
            let pb_type = read_u16_le(tlv, off)?;
            let used = read_u16_le(tlv, off + 2)?;
            let max = read_u16_le(tlv, off + 4)?;
            let max_num_len = tlv[off + 6];
            let max_name_len = tlv[off + 7];
            off += 8;

            if pb_type == PBM_PB_TYPE_ADN && target_sessions.contains(&session_type) {
                let cap = PbmCapacity {
                    session_type,
                    max_adn: i32::from(max),
                    used_adn: i32::from(used),
                    max_name_len: i32::from(max_name_len),
                    max_number_len: i32::from(max_num_len),
                    ..PbmCapacity::default()
                };
                // Prefer GLOBAL_PB_SLOT* if both exist, or whichever has larger max_adn.
                if best.is_none()
                    || session_type == target_sessions[0]
                    || cap.max_adn > best.map_or(0, |b| b.max_adn)
                {
                    best = Some(cap);
                }
            }
        }
    }

    Some(best.unwrap_or(PbmCapacity {
        session_type: target_sessions[0],
        ..PbmCapacity::default()
    }))
}

/// Encode `QMI_PBM_READ_RECORDS` (`0x0004`) request for ADN records `[start_id..=end_id]`.
pub fn encode_pbm_read_records(
    txn: u16,
    session_type: u8,
    start_id: u16,
    end_id: u16,
) -> Vec<u8> {
    let mut b = TlvBuilder::new_request(txn, QMI_PBM_READ_RECORDS, 12);
    let mut tlv = [0u8; 7];
    tlv[0] = session_type;
    tlv[1..3].copy_from_slice(&PBM_PB_TYPE_ADN.to_le_bytes());
    tlv[3..5].copy_from_slice(&start_id.to_le_bytes());
    tlv[5..7].copy_from_slice(&end_id.to_le_bytes());
    b.push_raw(0x01, &tlv);
    b.finish()
}

/// Encode `QMI_PBM_WRITE_RECORD` (`0x0005`) request (`record_id = 0` adds a new record).
pub fn encode_pbm_write_record(
    txn: u16,
    session_type: u8,
    record_id: u16,
    number: &str,
    name: &str,
) -> Vec<u8> {
    let num_b = number.as_bytes();
    let name_b = name.as_bytes();
    let num_len = num_b.len().min(u8::MAX as usize) as u8;
    let name_len = name_b.len().min(u8::MAX as usize) as u8;
    let num_type: u8 = if number.starts_with('+') { 0x01 } else { 0x00 }; // 1=INTERNATIONAL, 0=UNKNOWN
    let num_plan: u8 = 0x01; // ISDN

    let mut tlv = Vec::with_capacity(9 + num_len as usize + name_len as usize);
    tlv.push(session_type);
    tlv.extend_from_slice(&PBM_PB_TYPE_ADN.to_le_bytes());
    tlv.extend_from_slice(&record_id.to_le_bytes());
    tlv.push(num_type);
    tlv.push(num_plan);
    tlv.push(num_len);
    tlv.extend_from_slice(&num_b[..num_len as usize]);
    tlv.push(name_len);
    tlv.extend_from_slice(&name_b[..name_len as usize]);

    let mut b = TlvBuilder::new_request(txn, QMI_PBM_WRITE_RECORD, 4 + tlv.len());
    b.push_raw(0x01, &tlv);
    b.finish()
}

/// Decode `QMI_PBM_WRITE_RECORD` (`0x0005`) response -> `Ok(record_id)` or `Err(qmi_err)`.
pub fn decode_pbm_write_record(payload: &[u8]) -> Result<i32, u16> {
    let (res, err) = parse_qmi_result(payload).ok_or(QMI_ERR_MALFORMED_MSG)?;
    if res != QMI_RESULT_SUCCESS {
        return Err(err);
    }
    if let Some(v) = find_tlv(payload, 0x01) {
        if let Some(id) = read_u16_le(v, 0) {
            return Ok(i32::from(id));
        }
    }
    Ok(1)
}

/// Encode `QMI_PBM_DELETE_RECORD` (`0x0006`) request.
pub fn encode_pbm_delete_record(txn: u16, session_type: u8, record_id: u16) -> Vec<u8> {
    let mut tlv = [0u8; 5];
    tlv[0] = session_type;
    tlv[1..3].copy_from_slice(&PBM_PB_TYPE_ADN.to_le_bytes());
    tlv[3..5].copy_from_slice(&record_id.to_le_bytes());
    let mut b = TlvBuilder::new_request(txn, QMI_PBM_DELETE_RECORD, 10);
    b.push_raw(0x01, &tlv);
    b.finish()
}

/// Encode `QMI_CAT_SEND_TR` (`0x0022`) request for `sendTerminalResponseToSim`.
pub fn encode_cat_send_tr(txn: u16, slot: usize, tr_bytes: &[u8]) -> Vec<u8> {
    let len = tr_bytes.len().min(u16::MAX as usize) as u16;
    let mut tlv = Vec::with_capacity(6 + len as usize);
    tlv.extend_from_slice(&0u32.to_le_bytes()); // uim_ref_id
    tlv.extend_from_slice(&len.to_le_bytes());
    tlv.extend_from_slice(&tr_bytes[..len as usize]);

    let mut b = TlvBuilder::new_request(txn, QMI_CAT_SEND_TR, 12 + tlv.len());
    b.push_raw(0x01, &tlv);
    b.push_u8(0x10, (slot as u8).saturating_add(1));
    b.finish()
}

/// Encode `QMI_CAT_SEND_ENVELOPE_CMD` (`0x0024`) request for `sendEnvelope` / `sendEnvelopeWithStatus`.
pub fn encode_cat_send_envelope(txn: u16, slot: usize, env_bytes: &[u8]) -> Vec<u8> {
    // Infer CAT envelope cmd_type from BER-TLV tag: 0xD3 = Menu Selection (1), 0xD6 = Event Download (2).
    let cmd_type: u16 = match env_bytes.first().copied() {
        Some(0xD3) => 0x0001,
        Some(0xD6) => 0x0002,
        _ => 0x0001,
    };
    let len = env_bytes.len().min(u16::MAX as usize) as u16;
    let mut tlv = Vec::with_capacity(4 + len as usize);
    tlv.extend_from_slice(&cmd_type.to_le_bytes());
    tlv.extend_from_slice(&len.to_le_bytes());
    tlv.extend_from_slice(&env_bytes[..len as usize]);

    let mut b = TlvBuilder::new_request(txn, QMI_CAT_SEND_ENVELOPE_CMD, 12 + tlv.len());
    b.push_raw(0x01, &tlv);
    b.push_u8(0x10, (slot as u8).saturating_add(1));
    b.finish()
}

/// Decode `QMI_CAT_SEND_ENVELOPE_CMD` (`0x0024`) response.
pub fn decode_cat_send_envelope(payload: &[u8]) -> UimApduResp {
    let qmi_error = match parse_qmi_result(payload) {
        Some((QMI_RESULT_SUCCESS, _)) => 0,
        Some((_, err)) => err,
        None => QMI_ERR_MALFORMED_MSG,
    };
    let (sw1, sw2) = find_tlv(payload, 0x10)
        .filter(|v| v.len() >= 2)
        .map(|v| (v[0], v[1]))
        .unwrap_or((if qmi_error == 0 { 0x90 } else { 0x6F }, 0x00));
    let data = find_tlv(payload, 0x11)
        .and_then(|v| {
            let n = read_u16_le(v, 0)? as usize;
            let take = n.min(v.len().saturating_sub(2));
            Some(v[2..2 + take].to_vec())
        })
        .unwrap_or_default();
    UimApduResp {
        qmi_error,
        sw1,
        sw2,
        data,
    }
}

// ---------------------------------------------------------------------------
// Gap 4: CS Supplementary Services & Call Fail Cause (`QMI_VOICE 0x0009`)
// ---------------------------------------------------------------------------

/// Decoded Call Forwarding entry (`IRadioVoice` `CallForwardInfo`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VoiceCallForwardEntry {
    pub status: i32,
    pub reason: i32,
    pub service_class: i32,
    pub toa: i32,
    pub number: String,
    pub time_seconds: i32,
}

#[inline]
fn android_cf_reason_to_qmi(reason: i32) -> u8 {
    match reason {
        0 => 0x01, // UNCONDITIONAL
        1 => 0x02, // MOBILE_BUSY
        2 => 0x03, // NO_REPLY
        3 => 0x04, // UNREACHABLE
        4 => 0x05, // ALL_FORWARDING
        5 => 0x06, // ALL_CONDITIONAL
        _ => 0x01,
    }
}

#[inline]
fn android_cf_action_to_qmi_service(action: i32) -> u8 {
    match action {
        0 => 0x02, // STATUS_DISABLE -> VOICE_SERVICE_DEACTIVATE
        1 => 0x01, // STATUS_ENABLE -> VOICE_SERVICE_ACTIVATE
        3 => 0x03, // STATUS_REGISTRATION -> VOICE_SERVICE_REGISTER
        4 => 0x04, // STATUS_ERASURE -> VOICE_SERVICE_ERASE
        _ => 0x01,
    }
}

/// Encode `QMI_VOICE_GET_CALL_FORWARDING` (`0x0038`) request.
pub fn encode_voice_get_call_forwarding(txn: u16, reason: i32, service_class: i32) -> Vec<u8> {
    let mut b = TlvBuilder::new_request(txn, QMI_VOICE_GET_CALL_FORWARDING, 12);
    b.push_u8(0x01, android_cf_reason_to_qmi(reason));
    if service_class > 0 {
        b.push_u8(0x10, service_class as u8);
    }
    b.finish()
}

/// Decode `QMI_VOICE_GET_CALL_FORWARDING` (`0x0038`) response (`TLV 0x10`).
pub fn decode_voice_get_call_forwarding(
    payload: &[u8],
    default_reason: i32,
) -> Result<Vec<VoiceCallForwardEntry>, u16> {
    let (res, err) = parse_qmi_result(payload).ok_or(QMI_ERR_MALFORMED_MSG)?;
    if res != QMI_RESULT_SUCCESS {
        return Err(err);
    }
    let mut out = Vec::new();
    let Some(tlv) = find_tlv(payload, 0x10) else {
        return Ok(out);
    };
    if tlv.is_empty() {
        return Ok(out);
    }
    let count = tlv[0] as usize;
    let mut off = 1usize;
    for _ in 0..count {
        if off + 4 > tlv.len() {
            break;
        }
        let status = i32::from(tlv[off]);
        let service_class = i32::from(tlv[off + 1]);
        let time_seconds = i32::from(tlv[off + 2]);
        let num_len = tlv[off + 3] as usize;
        off += 4;
        if off + num_len > tlv.len() {
            break;
        }
        let number = core::str::from_utf8(&tlv[off..off + num_len])
            .map(String::from)
            .unwrap_or_default();
        off += num_len;
        let toa = if number.starts_with('+') { 145 } else { 129 };
        out.push(VoiceCallForwardEntry {
            status,
            reason: default_reason,
            service_class,
            toa,
            number,
            time_seconds,
        });
    }
    Ok(out)
}

/// Encode `QMI_VOICE_SET_SUPS_SERVICE` (`0x0033`) request for `setCallForward`.
pub fn encode_voice_set_call_forwarding(
    txn: u16,
    action: i32,
    reason: i32,
    service_class: i32,
    number: &str,
    time_seconds: i32,
) -> Vec<u8> {
    let mut b = TlvBuilder::new_request(txn, QMI_VOICE_SET_SUPS_SERVICE, 24 + number.len());
    b.push_raw(
        0x01,
        &[
            android_cf_action_to_qmi_service(action),
            android_cf_reason_to_qmi(reason),
        ],
    );
    if service_class > 0 {
        b.push_u8(0x10, service_class as u8);
    }
    if !number.is_empty() {
        b.push_str(0x13, number);
    }
    if time_seconds > 0 {
        b.push_u8(0x14, time_seconds.min(255) as u8);
    }
    b.finish()
}

/// Encode `QMI_VOICE_GET_CALL_WAITING` (`0x0039`) request.
pub fn encode_voice_get_call_waiting(txn: u16, service_class: i32) -> Vec<u8> {
    let mut b = TlvBuilder::new_request(txn, QMI_VOICE_GET_CALL_WAITING, 8);
    if service_class > 0 {
        b.push_u8(0x01, service_class as u8);
    }
    b.finish()
}

/// Decode `QMI_VOICE_GET_CALL_WAITING` (`0x0039`) response (`TLV 0x10 = service_class: u8`).
pub fn decode_voice_get_call_waiting(payload: &[u8]) -> Result<(bool, i32), u16> {
    let (res, err) = parse_qmi_result(payload).ok_or(QMI_ERR_MALFORMED_MSG)?;
    if res != QMI_RESULT_SUCCESS {
        return Err(err);
    }
    let sc = find_tlv(payload, 0x10)
        .and_then(|v| v.first().copied())
        .map(i32::from)
        .unwrap_or(0);
    Ok((sc != 0, sc))
}

/// Encode `QMI_VOICE_SET_SUPS_SERVICE` (`0x0033`) request for `setCallWaiting`.
pub fn encode_voice_set_call_waiting(txn: u16, enable: bool, service_class: i32) -> Vec<u8> {
    let mut b = TlvBuilder::new_request(txn, QMI_VOICE_SET_SUPS_SERVICE, 12);
    // service: 1=ACTIVATE, 2=DEACTIVATE; reason: 0x0F (15) = VOICE_REASON_CALLWAITING
    b.push_raw(0x01, &[if enable { 0x01 } else { 0x02 }, 0x0F]);
    if service_class > 0 {
        b.push_u8(0x10, service_class as u8);
    }
    b.finish()
}

/// Encode `QMI_VOICE_GET_CLIP` (`0x0036`) request.
pub fn encode_voice_get_clip(txn: u16) -> Vec<u8> {
    TlvBuilder::new_request(txn, QMI_VOICE_GET_CLIP, 0).finish()
}

/// Decode `QMI_VOICE_GET_CLIP` (`0x0036`) response -> Android `ClipStatus` (`0=PROVISIONED, 1=UNPROVISIONED, 2=UNKNOWN`).
pub fn decode_voice_get_clip(payload: &[u8]) -> Result<i32, u16> {
    let (res, err) = parse_qmi_result(payload).ok_or(QMI_ERR_MALFORMED_MSG)?;
    if res != QMI_RESULT_SUCCESS {
        return Err(err);
    }
    // TLV 0x10: [active: u8, provision_status: u8] (QMI: 0=NOT_PROVISIONED, 1=PROVISIONED)
    let status = match find_tlv(payload, 0x10) {
        Some(v) if v.len() >= 2 => match v[1] {
            1 => 0, // ClipStatus::PROVISIONED
            0 => 1, // ClipStatus::UNPROVISIONED
            _ => 2, // ClipStatus::UNKNOWN
        },
        _ => 2,
    };
    Ok(status)
}

/// Encode `QMI_VOICE_GET_CLIR` (`0x0035`) request.
pub fn encode_voice_get_clir(txn: u16) -> Vec<u8> {
    TlvBuilder::new_request(txn, QMI_VOICE_GET_CLIR, 0).finish()
}

/// Decode `QMI_VOICE_GET_CLIR` (`0x0035`) response -> `(n, m)` for `getClirResponse`.
pub fn decode_voice_get_clir(payload: &[u8]) -> Result<(i32, i32), u16> {
    let (res, err) = parse_qmi_result(payload).ok_or(QMI_ERR_MALFORMED_MSG)?;
    if res != QMI_RESULT_SUCCESS {
        return Err(err);
    }
    let (n, m) = match find_tlv(payload, 0x10) {
        Some(v) if v.len() >= 2 => (i32::from(v[0]), i32::from(v[1])),
        _ => (0, 2), // default, unknown
    };
    Ok((n, m))
}

/// Encode `QMI_VOICE_SET_SUPS_SERVICE` (`0x0033`) request for `setClir`.
/// Android `status`: `0 = default`, `1 = invocation` (suppress number), `2 = suppression` (allow).
pub fn encode_voice_set_clir(txn: u16, status: i32) -> Vec<u8> {
    let mut b = TlvBuilder::new_request(txn, QMI_VOICE_SET_SUPS_SERVICE, 8);
    // reason 0x10 (16) = CLIR; service: 1=ACTIVATE (invocation), 2=DEACTIVATE (suppression)
    let svc = match status {
        1 => 0x01,
        2 => 0x02,
        _ => 0x02,
    };
    b.push_raw(0x01, &[svc, 0x10]);
    b.finish()
}

/// Encode `QMI_VOICE_GET_CALL_BARRING` (`0x0037`) request for facility strings (`AO`, `OI`, etc.).
pub fn encode_voice_get_call_barring(txn: u16, facility: &str, service_class: i32) -> Option<Vec<u8>> {
    let reason: u8 = match facility {
        "AO" => 0x07, // ALLOUTGOING
        "OI" => 0x08, // OUTGOINGINT
        "OX" => 0x09, // OUTGOINGINTEXTOHOME
        "AI" => 0x0A, // ALLINCOMING
        "IR" => 0x0B, // INCOMINGROAMING
        "AB" => 0x0C, // BARALL
        "AG" => 0x0D, // BARALLOUTGOING
        "AC" => 0x0E, // BARALLINCOMING
        _ => return None,
    };
    let mut b = TlvBuilder::new_request(txn, QMI_VOICE_GET_CALL_BARRING, 12);
    b.push_u8(0x01, reason);
    if service_class > 0 {
        b.push_u8(0x10, service_class as u8);
    }
    Some(b.finish())
}

/// Map Qualcomm `QMI_VOICE` `call_end_reason` (`u16`) to Android `LastCallFailCause` (`i32`).
#[inline]
pub fn map_qmi_call_end_reason_to_ril(qmi_cause: u16) -> i32 {
    match qmi_cause {
        0 => 16,      // NORMAL_CLEARING
        1 => 1,       // UNOBTAINABLE_NUMBER
        3 => 3,       // NO_ROUTE_TO_DESTINATION
        16 => 16,     // NORMAL
        17 => 17,     // BUSY
        18 | 19 => 18, // NO_USER_RESPONDING
        21 => 21,     // CALL_REJECTED
        22 => 22,     // NUMBER_CHANGED
        27 => 27,     // DESTINATION_OUT_OF_ORDER
        28 => 28,     // INVALID_NUMBER_FORMAT
        31 => 31,     // NORMAL_UNSPECIFIED
        34 => 34,     // CONGESTION
        41 => 41,     // TEMPORARY_FAILURE
        42 => 42,     // SWITCHING_CONGESTION
        65 => 65,     // BEARER_CAPABILITY_NOT_AUTHORIZED
        68 => 68,     // ACM_LIMIT_EXCEEDED
        240 => 240,   // CALL_BARRED
        241 => 241,   // FDN_BLOCKED
        _ if (1..=127).contains(&qmi_cause) => i32::from(qmi_cause),
        _ => 16, // Default NORMAL
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::qmi_codecs::decode_frame;

    #[test]
    fn base64_roundtrip_and_vectors() {
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
        assert_eq!(base64_decode("Zm9vYmFy").as_deref(), Some(&b"foobar"[..]));
        assert_eq!(base64_decode("Zg==").as_deref(), Some(&b"f"[..]));
        assert_eq!(base64_decode("Zm8=").as_deref(), Some(&b"fo"[..]));
        // 16-byte RAND + 16-byte AUTN challenge roundtrip
        let chal: Vec<u8> = (0u8..34).collect();
        let b64 = base64_encode(&chal);
        assert_eq!(base64_decode(&b64).as_deref(), Some(chal.as_slice()));
    }

    #[test]
    fn uim_pin_unblock_and_change_codecs() {
        let aid = [0xA0, 0x00, 0x00, 0x00, 0x87, 0x10, 0x02];
        let unblock = encode_uim_unblock_pin(7, 0, &aid, 1, "12345678", "4321");
        let (hdr, payload) = decode_frame(&unblock).unwrap();
        assert_eq!(hdr.msg_id, QMI_UIM_UNBLOCK_PIN);
        let tlv2 = find_tlv(payload, 0x02).unwrap();
        assert_eq!(tlv2[0], 1); // pin_id=1
        assert_eq!(tlv2[1], 8); // puk_len
        assert_eq!(&tlv2[2..10], b"12345678");
        assert_eq!(tlv2[10], 4); // new_pin_len
        assert_eq!(&tlv2[11..15], b"4321");

        let change = encode_uim_change_pin(8, 1, &aid, 2, "1111", "2222");
        let (hdr2, payload2) = decode_frame(&change).unwrap();
        assert_eq!(hdr2.msg_id, QMI_UIM_CHANGE_PIN);
        let tlv1 = find_tlv(payload2, 0x01).unwrap();
        assert_eq!(tlv1[0], UIM_SESSION_GW_SEC);
        let tlv2c = find_tlv(payload2, 0x02).unwrap();
        assert_eq!(tlv2c[0], 2); // pin_id=2

        // Decode PIN error with 2 retries left, 10 PUK retries left
        let mut rb = TlvBuilder::with_capacity(crate::qmi_codecs::QMI_CTRL_RESP, 8, QMI_UIM_CHANGE_PIN, 16);
        rb.push_raw(0x02, &[0x01, 0x00, 0x0C, 0x00]); // result=1, err=0x000C (INCORRECT_PIN)
        rb.push_raw(0x10, &[2, 10]);
        let resp_frame = rb.finish();
        let (_, rpayload) = decode_frame(&resp_frame).unwrap();
        let res = decode_uim_pin_result(rpayload);
        assert_eq!(res.qmi_error, 0x000C);
        assert_eq!(res.verify_retries_left, 2);
        assert_eq!(res.unblock_retries_left, 10);
    }

    #[test]
    fn uim_logical_channel_live_sm8735_wire_decode() {
        // Exact live SM8735 QMI_UIM 0x003F open response captured via yv-agent on cf49eff5
        let hex_resp = "0202003f004b00020400000000001238003762358202782183027fff8410a0000000871002ff49ffff89061500ffa503ca01008a01058b032f0612c60c90016083010183018183010a110200900010010001";
        let bytes = crate::hw_simd::hex_decode_pdu(hex_resp).unwrap();
        let (hdr, payload) = decode_frame(&bytes).unwrap();
        assert_eq!(hdr.msg_id, QMI_UIM_LOGICAL_CHANNEL);
        let dec = decode_uim_open_logical_channel(payload);
        assert_eq!(dec.qmi_error, 0);
        assert_eq!(dec.channel_id, 1);
        assert_eq!(dec.sw1, 0x90);
        assert_eq!(dec.sw2, 0x00);
        assert_eq!(dec.select_response.len(), 0x37 + 2);
        assert_eq!(dec.select_response[0], 0x62); // FCP template tag
        assert_eq!(&dec.select_response[dec.select_response.len() - 2..], &[0x90, 0x00]);
    }

    #[test]
    fn uim_apdu_and_auth_codecs() {
        let apdu = assemble_iso7816_apdu(0x00, 0xA4, 0x04, 0x00, 7, &[0xA0, 0x00, 0x00, 0x00, 0x87, 0x10, 0x02]);
        assert_eq!(apdu.len(), 12);
        let req = encode_uim_send_apdu(10, 0, Some(1), &apdu);
        let (hdr, payload) = decode_frame(&req).unwrap();
        assert_eq!(hdr.msg_id, QMI_UIM_SEND_APDU);
        assert_eq!(find_tlv(payload, 0x01), Some(&[1u8][..]));
        assert_eq!(find_tlv(payload, 0x10), Some(&[1u8][..]));

        let mut rb = TlvBuilder::with_capacity(crate::qmi_codecs::QMI_CTRL_RESP, 10, QMI_UIM_SEND_APDU, 24);
        rb.push_raw(0x02, &[0x00, 0x00, 0x00, 0x00]);
        rb.push_raw(0x10, &[0x04, 0x00, 0xDE, 0xAD, 0x90, 0x00]);
        let rframe = rb.finish();
        let (_, rpayload) = decode_frame(&rframe).unwrap();
        let dec = decode_uim_send_apdu(rpayload);
        assert_eq!(dec.qmi_error, 0);
        assert_eq!(dec.sw1, 0x90);
        assert_eq!(dec.sw2, 0x00);
        assert_eq!(dec.data, &[0xDE, 0xAD]);

        // Auth encode & decode
        let auth_req = encode_uim_authenticate(11, 0, &[0xA0, 0x00], 129, &[0x10, 0xAA, 0xBB]);
        let (ahdr, apayload) = decode_frame(&auth_req).unwrap();
        assert_eq!(ahdr.msg_id, QMI_UIM_AUTHENTICATE);
        let atlv2 = find_tlv(apayload, 0x02).unwrap();
        assert_eq!(atlv2[0], 0x03); // 3G AKA
        assert_eq!(&atlv2[1..3], &3u16.to_le_bytes());
        assert_eq!(&atlv2[3..6], &[0x10, 0xAA, 0xBB]);
    }

    #[test]
    fn pbm_capabilities_live_sm8735_wire_decode() {
        // Exact live SM8735 QMI_PBM 0x0003 response captured via yv-agent on cf49eff5
        let hex_resp = "020200030047000204000000000010210004020007000002040000000100280a100007000900281a0601010000009600280a150300010600181300010601000000000000010196002a0a00000000";
        let bytes = crate::hw_simd::hex_decode_pdu(hex_resp).unwrap();
        let (hdr, payload) = decode_frame(&bytes).unwrap();
        assert_eq!(hdr.msg_id, QMI_PBM_GET_ALL_PB_CAPABILITIES);
        let cap = decode_pbm_all_capabilities(payload, 0).unwrap();
        assert_eq!(cap.session_type, PBM_SESSION_GLOBAL_SLOT1);
        assert_eq!(cap.max_adn, 150);
        assert_eq!(cap.used_adn, 0);
        assert_eq!(cap.max_number_len, 40);
        assert_eq!(cap.max_name_len, 10);
    }

    #[test]
    fn cat_tr_and_envelope_codecs() {
        let tr = encode_cat_send_tr(12, 0, &[0x81, 0x03, 0x01, 0x21, 0x80]);
        let (hdr, payload) = decode_frame(&tr).unwrap();
        assert_eq!(hdr.msg_id, QMI_CAT_SEND_TR);
        assert_eq!(find_tlv(payload, 0x10), Some(&[1u8][..]));

        let env = encode_cat_send_envelope(13, 0, &[0xD3, 0x07, 0x82, 0x02, 0x01, 0x81]);
        let (ehdr, epayload) = decode_frame(&env).unwrap();
        assert_eq!(ehdr.msg_id, QMI_CAT_SEND_ENVELOPE_CMD);
        let etlv1 = find_tlv(epayload, 0x01).unwrap();
        assert_eq!(&etlv1[0..2], &1u16.to_le_bytes()); // menu selection
    }

    #[test]
    fn voice_sups_codecs_roundtrip() {
        // Call forwarding decode
        let mut cfb = TlvBuilder::with_capacity(crate::qmi_codecs::QMI_CTRL_RESP, 20, QMI_VOICE_GET_CALL_FORWARDING, 32);
        cfb.push_raw(0x02, &[0, 0, 0, 0]);
        let mut entry = Vec::new();
        entry.push(1); // count
        entry.push(1); // status = active
        entry.push(1); // service_class = voice
        entry.push(20); // no_reply_timer = 20s
        entry.push(5); // num_len
        entry.extend_from_slice(b"+6281");
        cfb.push_raw(0x10, &entry);
        let cf_frame = cfb.finish();
        let (_, cf_payload) = decode_frame(&cf_frame).unwrap();
        let list = decode_voice_get_call_forwarding(cf_payload, 2).unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].status, 1);
        assert_eq!(list[0].reason, 2);
        assert_eq!(list[0].toa, 145);
        assert_eq!(list[0].number, "+6281");
        assert_eq!(list[0].time_seconds, 20);

        // Call waiting decode
        let mut cwb = TlvBuilder::with_capacity(crate::qmi_codecs::QMI_CTRL_RESP, 21, QMI_VOICE_GET_CALL_WAITING, 16);
        cwb.push_raw(0x02, &[0, 0, 0, 0]);
        cwb.push_u8(0x10, 0x01);
        let cw_frame = cwb.finish();
        let (_, cw_payload) = decode_frame(&cw_frame).unwrap();
        assert_eq!(decode_voice_get_call_waiting(cw_payload), Ok((true, 1)));

        // CLIP decode
        let mut clb = TlvBuilder::with_capacity(crate::qmi_codecs::QMI_CTRL_RESP, 22, QMI_VOICE_GET_CLIP, 16);
        clb.push_raw(0x02, &[0, 0, 0, 0]);
        clb.push_raw(0x10, &[1, 1]); // active=1, provisioned=1 -> ClipStatus::PROVISIONED (0)
        let cl_frame = clb.finish();
        let (_, cl_payload) = decode_frame(&cl_frame).unwrap();
        assert_eq!(decode_voice_get_clip(cl_payload), Ok(0));

        // CLIR decode
        let mut clrb = TlvBuilder::with_capacity(crate::qmi_codecs::QMI_CTRL_RESP, 23, QMI_VOICE_GET_CLIR, 16);
        clrb.push_raw(0x02, &[0, 0, 0, 0]);
        clrb.push_raw(0x10, &[0, 4]); // n=0, m=4 (temp allowed)
        let clr_frame = clrb.finish();
        let (_, clr_payload) = decode_frame(&clr_frame).unwrap();
        assert_eq!(decode_voice_get_clir(clr_payload), Ok((0, 4)));

        // Call end reason mapping
        assert_eq!(map_qmi_call_end_reason_to_ril(17), 17); // BUSY
        assert_eq!(map_qmi_call_end_reason_to_ril(21), 21); // CALL_REJECTED
        assert_eq!(map_qmi_call_end_reason_to_ril(0), 16);  // NORMAL
    }
}
