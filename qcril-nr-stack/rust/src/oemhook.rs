//! Byte-exact Ghidra-verified `oemhook::utils` wire codecs for QCRIL-NR.
//!
//! Frame layouts verified against stock `qcrilNrd` / `oemhook::utils`:
//! - Unsolicited OEM hook raw frame (`construct_oem_hook_raw`): 20-byte header + payload
//!   - `[0..4]`   `OEMHOOK_UNSOL_ID` (`0x0404u32` LE)
//!   - `[4..12]`  `QOEMHOOK_MAGIC` (`*b"QOEMHOOK"`)
//!   - `[12..16]` `msg_id` (`u32` LE)
//!   - `[16..20]` `payload.len() as u32` (LE)
//!   - `[20..]`   `payload`
//! - Generic OEM request (`decode_generic_request`): minimum 12-byte header + payload
//!   - `[8..10]`  `service_id` (`u16` LE)
//!   - `[10..12]` `msg_id` (`u16` LE)
//!   - `[12..]`   `payload`
//! - Generic OEM response payload (`encode_generic_response_payload`): 14-byte header + QMI payload
//!   - `[0..4]`   `OEMHOOK_GENERIC_RESP_ID` (`0x0008_0064u32` LE)
//!   - `[4..8]`   `(qmi_payload.len() + 6) as u32` (LE)
//!   - `[8..10]`  `service_id` (`u16` LE)
//!   - `[10..12]` `msg_id` (`u16` LE)
//!   - `[12..14]` `err as u16` (LE)
//!   - `[14..]`   `qmi_payload`

use alloc::vec::Vec;

/// 8-byte Qualcomm OEM hook magic tag (`"QOEMHOOK"`).
pub const QOEMHOOK_MAGIC: [u8; 8] = *b"QOEMHOOK";

/// Unsolicited OEM hook raw indication ID (`0x0404`).
pub const OEMHOOK_UNSOL_ID: u32 = 0x0404;

/// Generic OEM hook response message ID (`0x0008_0064`).
pub const OEMHOOK_GENERIC_RESP_ID: u32 = 0x0008_0064;

/// Fixed header size (bytes) of an unsolicited OEM hook raw frame.
pub const OEMHOOK_RAW_HEADER_LEN: usize = 20;

/// Minimum header size (bytes) of a generic OEM hook request buffer.
pub const OEMHOOK_GENERIC_REQ_HEADER_LEN: usize = 12;

/// Fixed header size (bytes) of a generic OEM hook response payload.
pub const OEMHOOK_GENERIC_RESP_HEADER_LEN: usize = 14;

/// Decoded generic OEM hook request referencing the original input buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GenericOemRequest<'a> {
    pub service_id: u16,
    pub msg_id: u16,
    pub payload: &'a [u8],
}

/// Decoded unsolicited OEM hook raw frame referencing the original input buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OemHookRawFrame<'a> {
    pub unsol_id: u32,
    pub msg_id: u32,
    pub payload: &'a [u8],
}

/// Constructs a byte-exact unsolicited OEM hook raw frame.
///
/// Wire layout (20-byte header followed by `payload`):
/// - `[0..4]`   `0x0404u32` little-endian (`OEMHOOK_UNSOL_ID`)
/// - `[4..12]`  `b"QOEMHOOK"` (`QOEMHOOK_MAGIC`)
/// - `[12..16]` `msg_id` little-endian
/// - `[16..20]` `payload.len() as u32` little-endian
/// - `[20..]`   `payload`
pub fn construct_oem_hook_raw(msg_id: u32, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(OEMHOOK_RAW_HEADER_LEN + payload.len());
    out.extend_from_slice(&OEMHOOK_UNSOL_ID.to_le_bytes());
    out.extend_from_slice(&QOEMHOOK_MAGIC);
    out.extend_from_slice(&msg_id.to_le_bytes());
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(payload);
    out
}

/// Parses an unsolicited OEM hook raw frame produced by [`construct_oem_hook_raw`].
///
/// Validates the 20-byte header, `QOEMHOOK_MAGIC` at `[4..12]`, and that the
/// declared payload length at `[16..20]` fits inside `buf[20..]`.
pub fn parse_oem_hook_raw(buf: &[u8]) -> Option<OemHookRawFrame<'_>> {
    if buf.len() < OEMHOOK_RAW_HEADER_LEN {
        return None;
    }
    if buf[4..12] != QOEMHOOK_MAGIC {
        return None;
    }
    let unsol_id = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
    let msg_id = u32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]]);
    let declared_len = u32::from_le_bytes([buf[16], buf[17], buf[18], buf[19]]) as usize;
    let payload_end = OEMHOOK_RAW_HEADER_LEN.checked_add(declared_len)?;
    if buf.len() < payload_end {
        return None;
    }
    Some(OemHookRawFrame {
        unsol_id,
        msg_id,
        payload: &buf[OEMHOOK_RAW_HEADER_LEN..payload_end],
    })
}

/// Decodes a generic OEM hook request buffer.
///
/// Requires `buf.len() >= 12`:
/// - `[8..10]`  `service_id` (`u16` LE)
/// - `[10..12]` `msg_id` (`u16` LE)
/// - `[12..]`   `payload`
pub fn decode_generic_request(buf: &[u8]) -> Option<GenericOemRequest<'_>> {
    if buf.len() < OEMHOOK_GENERIC_REQ_HEADER_LEN {
        return None;
    }
    let service_id = u16::from_le_bytes([buf[8], buf[9]]);
    let msg_id = u16::from_le_bytes([buf[10], buf[11]]);
    Some(GenericOemRequest {
        service_id,
        msg_id,
        payload: &buf[OEMHOOK_GENERIC_REQ_HEADER_LEN..],
    })
}

/// Encodes a byte-exact generic OEM hook response payload.
///
/// Wire layout (14-byte header followed by `qmi_payload`):
/// - `[0..4]`   `0x0008_0064u32` little-endian (`OEMHOOK_GENERIC_RESP_ID`)
/// - `[4..8]`   `(qmi_payload.len() + 6) as u32` little-endian
/// - `[8..10]`  `service_id` little-endian
/// - `[10..12]` `msg_id` little-endian
/// - `[12..14]` `err as u16` little-endian
/// - `[14..]`   `qmi_payload`
pub fn encode_generic_response_payload(
    service_id: u16,
    msg_id: u16,
    err: i16,
    qmi_payload: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(OEMHOOK_GENERIC_RESP_HEADER_LEN + qmi_payload.len());
    let body_len = (qmi_payload.len() + 6) as u32;
    out.extend_from_slice(&OEMHOOK_GENERIC_RESP_ID.to_le_bytes());
    out.extend_from_slice(&body_len.to_le_bytes());
    out.extend_from_slice(&service_id.to_le_bytes());
    out.extend_from_slice(&msg_id.to_le_bytes());
    out.extend_from_slice(&(err as u16).to_le_bytes());
    out.extend_from_slice(qmi_payload);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn construct_oem_hook_raw_exact_20_byte_header_and_payload() {
        let payload = [0xDE, 0xAD, 0xBE, 0xEF, 0x42];
        let msg_id: u32 = 0x0008_0003;
        let frame = construct_oem_hook_raw(msg_id, &payload);

        assert_eq!(frame.len(), 20 + payload.len());
        // [0..4] = 0x0404 LE
        assert_eq!(&frame[0..4], &[0x04, 0x04, 0x00, 0x00]);
        assert_eq!(
            u32::from_le_bytes(frame[0..4].try_into().unwrap()),
            OEMHOOK_UNSOL_ID
        );
        // [4..12] = "QOEMHOOK"
        assert_eq!(&frame[4..12], b"QOEMHOOK");
        // [12..16] = msg_id LE
        assert_eq!(&frame[12..16], &[0x03, 0x00, 0x08, 0x00]);
        // [16..20] = payload.len() as u32 LE
        assert_eq!(&frame[16..20], &[0x05, 0x00, 0x00, 0x00]);
        // [20..] = payload
        assert_eq!(&frame[20..], &payload);

        // Round-trip parse verification
        let parsed = parse_oem_hook_raw(&frame).expect("valid raw frame");
        assert_eq!(parsed.unsol_id, OEMHOOK_UNSOL_ID);
        assert_eq!(parsed.msg_id, msg_id);
        assert_eq!(parsed.payload, &payload);
    }

    #[test]
    fn construct_oem_hook_raw_empty_payload_is_exactly_20_bytes() {
        let frame = construct_oem_hook_raw(0x1234_5678, &[]);
        assert_eq!(frame.len(), 20);
        assert_eq!(&frame[0..4], &[0x04, 0x04, 0x00, 0x00]);
        assert_eq!(&frame[4..12], &QOEMHOOK_MAGIC);
        assert_eq!(&frame[12..16], &[0x78, 0x56, 0x34, 0x12]);
        assert_eq!(&frame[16..20], &[0x00, 0x00, 0x00, 0x00]);
    }

    #[test]
    fn parse_oem_hook_raw_rejects_short_or_bad_magic() {
        assert!(parse_oem_hook_raw(&[0u8; 19]).is_none());
        let mut bad_magic = construct_oem_hook_raw(1, &[0xAA]);
        bad_magic[4] = b'X';
        assert!(parse_oem_hook_raw(&bad_magic).is_none());

        let mut truncated = construct_oem_hook_raw(1, &[0xAA, 0xBB, 0xCC]);
        truncated.pop();
        assert!(parse_oem_hook_raw(&truncated).is_none());
    }

    #[test]
    fn decode_generic_request_exact_12_byte_header_and_offsets() {
        // Buffers shorter than 12 bytes must return None.
        assert!(decode_generic_request(&[]).is_none());
        assert!(decode_generic_request(&[0u8; 11]).is_none());

        // Exactly 12 bytes -> empty payload.
        let mut exact12 = [0u8; 12];
        exact12[0..8].copy_from_slice(b"QOEMHOOK");
        exact12[8..10].copy_from_slice(&0x0003u16.to_le_bytes()); // service_id = 3 (NAS)
        exact12[10..12].copy_from_slice(&0x0024u16.to_le_bytes()); // msg_id = 0x0024
        let req = decode_generic_request(&exact12).expect("12-byte header valid");
        assert_eq!(req.service_id, 0x0003);
        assert_eq!(req.msg_id, 0x0024);
        assert!(req.payload.is_empty());

        // 12-byte header + 4-byte payload.
        let mut with_payload = Vec::from(exact12);
        with_payload.extend_from_slice(&[0x01, 0x02, 0x03, 0x04]);
        let req2 = decode_generic_request(&with_payload).expect("16-byte request valid");
        assert_eq!(req2.service_id, 0x0003);
        assert_eq!(req2.msg_id, 0x0024);
        assert_eq!(req2.payload, &[0x01, 0x02, 0x03, 0x04]);
    }

    #[test]
    fn encode_generic_response_payload_exact_14_byte_header_and_offsets() {
        let qmi_payload = [0x10, 0x20, 0x30];
        let resp = encode_generic_response_payload(0x000B, 0x0055, -2, &qmi_payload);

        assert_eq!(resp.len(), 14 + qmi_payload.len());
        // [0..4] = 0x0008_0064 LE
        assert_eq!(&resp[0..4], &[0x64, 0x00, 0x08, 0x00]);
        assert_eq!(
            u32::from_le_bytes(resp[0..4].try_into().unwrap()),
            OEMHOOK_GENERIC_RESP_ID
        );
        // [4..8] = (qmi_payload.len() + 6) as u32 LE = 9
        assert_eq!(&resp[4..8], &[0x09, 0x00, 0x00, 0x00]);
        // [8..10] = service_id LE = 0x000B
        assert_eq!(&resp[8..10], &[0x0B, 0x00]);
        // [10..12] = msg_id LE = 0x0055
        assert_eq!(&resp[10..12], &[0x55, 0x00]);
        // [12..14] = err as u16 LE (-2i16 == 0xFFFEu16 -> [0xFE, 0xFF])
        assert_eq!(&resp[12..14], &[0xFE, 0xFF]);
        // [14..] = qmi_payload
        assert_eq!(&resp[14..], &qmi_payload);
    }

    #[test]
    fn encode_generic_response_payload_empty_qmi_payload_is_14_bytes() {
        let resp = encode_generic_response_payload(0x0102, 0x0304, 0, &[]);
        assert_eq!(resp.len(), 14);
        assert_eq!(u32::from_le_bytes(resp[4..8].try_into().unwrap()), 6);
        assert_eq!(&resp[8..10], &[0x02, 0x01]);
        assert_eq!(&resp[10..12], &[0x04, 0x03]);
        assert_eq!(&resp[12..14], &[0x00, 0x00]);
    }
}
