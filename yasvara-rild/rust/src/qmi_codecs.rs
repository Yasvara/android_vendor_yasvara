//! Little-endian QMI service frame & TLV codecs (`no_std` + `alloc`).
//!
//! Covers the 7-byte QMI service header (QMUX SDU), stack-buffer zero-alloc
//! and heap-backed TLV builders, single-pass `TlvIter` parser, QMI result code
//! decoding (TLV `0x02`), NEON SIMD PDU/BCD/IMEI helpers, and Ghidra-verified
//! wire encoders/decoders for DMS, NAS, UIM, WDA, WDS, VOICE, and WMS.

use alloc::string::String;
use alloc::vec::Vec;

use crate::hw_simd::{
    bcd_decode_imsi, hex_decode_pdu, hex_encode_pdu_upper, trim_ascii_modem_str,
};

// ---------------------------------------------------------------------------
// QMI Service Frame Header Constants & Types
// ---------------------------------------------------------------------------

/// Length of the QMI service SDU header in bytes:
/// `ctrl_flags (1) + txn_id (2) + msg_id (2) + tlv_len (2)`.
pub const QMI_HDR_LEN: usize = 7;

/// QMI control flag: Request (`0x00`).
pub const QMI_CTRL_REQ: u8 = 0x00;
/// QMI control flag: Response (`0x02`).
pub const QMI_CTRL_RESP: u8 = 0x02;
/// QMI control flag: Indication (`0x04`).
pub const QMI_CTRL_IND: u8 = 0x04;

/// Standard QMI Service IDs.
pub const QMI_SVC_WDS: u8 = 0x01;
pub const QMI_SVC_DMS: u8 = 0x02;
pub const QMI_SVC_NAS: u8 = 0x03;
pub const QMI_SVC_WMS: u8 = 0x05;
pub const QMI_SVC_VOICE: u8 = 0x09;
pub const QMI_SVC_CAT: u8 = 0x0A;
pub const QMI_SVC_UIM: u8 = 0x0B;
pub const QMI_SVC_PBM: u8 = 0x0C;
pub const QMI_SVC_WDA: u8 = 0x1A;
pub const QMI_SVC_DSD: u8 = 0x2A;

/// Standard QMI Result TLV tag (`result: u16 LE, error: u16 LE`).
pub const QMI_TLV_RESULT: u8 = 0x02;
/// QMI result code: Success (`0x0000`).
pub const QMI_RESULT_SUCCESS: u16 = 0x0000;
/// QMI error code: Malformed message (`0x0001`).
pub const QMI_ERR_MALFORMED_MSG: u16 = 0x0001;

// Message IDs — DMS (0x02)
pub const QMI_DMS_SET_EVENT_REPORT: u16 = 0x0001;
pub const QMI_DMS_EVENT_REPORT_IND: u16 = 0x0001;
pub const QMI_DMS_INDICATION_REGISTER: u16 = 0x0003;
pub const QMI_DMS_GET_DEVICE_REV_ID: u16 = 0x0023;
pub const QMI_DMS_GET_DEVICE_SERIAL_NUMBERS: u16 = 0x0025;
pub const QMI_DMS_GET_OPERATING_MODE: u16 = 0x002D;
pub const QMI_DMS_SET_OPERATING_MODE: u16 = 0x002E;
pub const QMI_DMS_GET_SW_VERSION: u16 = 0x0051;
pub const QMI_DMS_BIND_SUBSCRIPTION: u16 = 0x0054;
pub const QMI_DMS_SET_AP_SW_VERSION: u16 = 0x0056;
pub const QMI_DMS_SET_DEVICE_STATE_IND_REG: u16 = 0x005E;
pub const QMI_DMS_SET_AP_VERSION: u16 = 0x0069;
pub const QMI_DMS_GET_DEVICE_STATE: u16 = 0x007C;

/// DMS operating mode constants (`DMS_SET_OPERATING_MODE` / `DMS_GET_OPERATING_MODE`).
pub const DMS_OP_MODE_ONLINE: u8 = 0x00;
pub const DMS_OP_MODE_LOW_POWER: u8 = 0x01;
pub const DMS_OP_MODE_OFFLINE: u8 = 0x03;
pub const DMS_OP_MODE_RESETTING: u8 = 0x04;
pub const DMS_OP_MODE_SHUTDOWN: u8 = 0x05;
pub const DMS_OP_MODE_PERSISTENT_LOW_POWER: u8 = 0x06;
pub const DMS_OP_MODE_MODE_ONLY_LOW_POWER: u8 = 0x07;

// Message IDs — NAS (0x03)
pub const QMI_NAS_INDICATION_REGISTER: u16 = 0x0003;
pub const QMI_NAS_PERFORM_NETWORK_SCAN: u16 = 0x0021;
pub const QMI_NAS_GET_SERVING_SYSTEM: u16 = 0x0024;
pub const QMI_NAS_SET_SYSTEM_SELECTION_PREFERENCE: u16 = 0x0033;
pub const QMI_NAS_GET_SYSTEM_SELECTION_PREFERENCE: u16 = 0x0034;
pub const QMI_NAS_GET_PLMN_NAME: u16 = 0x0044;
pub const QMI_NAS_GET_CELL_LOCATION_INFO: u16 = 0x0043;
pub const QMI_NAS_BIND_SUBSCRIPTION: u16 = 0x0045;
pub const QMI_NAS_GET_SYS_INFO: u16 = 0x004D;
pub const QMI_NAS_SYS_INFO_IND: u16 = 0x004E;
pub const QMI_NAS_GET_SIG_INFO: u16 = 0x004F;
pub const QMI_NAS_SIG_INFO_IND: u16 = 0x0051;
pub const QMI_NAS_SET_ENDC_CONFIG: u16 = 0x00E7;
pub const QMI_NAS_GET_ENDC_CONFIG: u16 = 0x00E8;

/// NAS `mode_pref` bitmask flag for 5G NR (`0x0040`).
pub const NAS_MODE_PREF_NR5G: u16 = 0x0040;

// Message IDs — UIM (0x0B)
pub const QMI_UIM_READ_TRANSPARENT: u16 = 0x0020;
pub const QMI_UIM_READ_RECORD: u16 = 0x0021;
pub const QMI_UIM_UPDATE_BINARY: u16 = 0x0022;
pub const QMI_UIM_UPDATE_RECORD: u16 = 0x0023;
pub const QMI_UIM_GET_FILE_ATTRIBUTES: u16 = 0x0024;
pub const QMI_UIM_SET_PIN_PROTECTION: u16 = 0x0025;
pub const QMI_UIM_VERIFY_PIN: u16 = 0x0026;
pub const QMI_UIM_UNBLOCK_PIN: u16 = 0x0027;
pub const QMI_UIM_CHANGE_PIN: u16 = 0x0028;
pub const QMI_UIM_EVENT_REG: u16 = 0x002E;
pub const QMI_UIM_GET_CARD_STATUS: u16 = 0x002F;
pub const QMI_UIM_POWER_DOWN: u16 = 0x0030;
pub const QMI_UIM_POWER_UP: u16 = 0x0031;
pub const QMI_UIM_STATUS_CHANGE_IND: u16 = 0x0032;
pub const QMI_UIM_AUTHENTICATE: u16 = 0x0034;
pub const QMI_UIM_SET_SERVICE_STATUS: u16 = 0x0036;
pub const QMI_UIM_GET_SERVICE_STATUS: u16 = 0x0037;
pub const QMI_UIM_CHANGE_PROVISIONING_SESSION: u16 = 0x0038;
pub const QMI_UIM_SEND_APDU: u16 = 0x003B;
pub const QMI_UIM_LOGICAL_CHANNEL: u16 = 0x003F;

// Message IDs — CAT (0x0A)
pub const QMI_CAT_SEND_TR: u16 = 0x0022;
pub const QMI_CAT_SEND_ENVELOPE_CMD: u16 = 0x0024;

// Message IDs — PBM (0x0C)
pub const QMI_PBM_GET_ALL_PB_CAPABILITIES: u16 = 0x0003;
pub const QMI_PBM_READ_RECORDS: u16 = 0x0004;
pub const QMI_PBM_WRITE_RECORD: u16 = 0x0005;
pub const QMI_PBM_DELETE_RECORD: u16 = 0x0006;
pub const QMI_UIM_GET_SLOTS_STATUS: u16 = 0x0047;
pub const QMI_UIM_SLOTS_STATUS_IND: u16 = 0x0048;
pub const QMI_UIM_STATUS: u16 = 0x0051;
pub const QMI_UIM_SWITCH_SLOT_EXT: u16 = 0x0062;

/// Common 3GPP EF_IMSI file ID (`0x6F07`) and USIM ADF path `[0x3F00, 0x7FFF]`.
pub const UIM_EF_IMSI: u16 = 0x6F07;
pub const UIM_PATH_USIM: [u16; 2] = [0x3F00, 0x7FFF];

// Message IDs — WDA (0x1A)
pub const QMI_WDA_SET_DATA_FORMAT: u16 = 0x0020;
pub const QMI_WDA_SET_QMAP_SETTINGS: u16 = 0x002B;
pub const QMI_WDA_SET_CAPABILITY: u16 = 0x0030;

// Message IDs — DSD (0x2A)
pub const QMI_DSD_GET_SYSTEM_STATUS: u16 = 0x0024;
pub const QMI_DSD_SYSTEM_STATUS_CHANGE: u16 = 0x0025;
pub const QMI_DSD_SYSTEM_STATUS_IND: u16 = 0x0026;
pub const QMI_DSD_BIND_SUBSCRIPTION: u16 = 0x0027;
pub const QMI_DSD_NOTIFY_DATA_SETTINGS: u16 = 0x0034;
pub const QMI_DSD_INDICATION_REGISTER: u16 = 0x0038;
pub const QMI_DSD_SWITCH_DDS: u16 = 0x004E;
pub const QMI_DSD_GET_CURRENT_DDS: u16 = 0x004F;

/// SM8735 binary-verified `QMI_DSD` 3GPP `rat_value` and `so_mask` bitmasks
/// (`libqcrilDataModule.so @ 0x1933a0`, `libqcrilNr.so @ 0x2131dc, 0x22b93c`).
pub const DSD_TECH_3GPP: u32 = 0;
pub const DSD_RAT_LTE: u32 = 3;
pub const DSD_RAT_5G: u32 = 6;
pub const DSD_SO_MASK_LTE_CA_DL: u64 = 1u64 << 16;
pub const DSD_SO_MASK_LTE_CA_UL: u64 = 1u64 << 17;
pub const DSD_SO_MASK_5G_MMWAVE: u64 = 1u64 << 42;
pub const DSD_SO_MASK_5G_NSA: u64 = 1u64 << 43;
pub const DSD_SO_MASK_5G_SA: u64 = 1u64 << 44;

// Message IDs — WDS (0x01)
pub const QMI_WDS_SET_EVENT_REPORT: u16 = 0x0001;
pub const QMI_WDS_EVENT_REPORT_IND: u16 = 0x0001;
pub const QMI_WDS_INDICATION_REGISTER: u16 = 0x0003;
pub const QMI_WDS_START_NETWORK_INTERFACE: u16 = 0x0020;
pub const QMI_WDS_STOP_NETWORK_INTERFACE: u16 = 0x0021;
pub const QMI_WDS_PKT_SRVC_STATUS_IND: u16 = 0x0022;
pub const QMI_WDS_GET_CURRENT_CHANNEL_RATE: u16 = 0x0023;
pub const QMI_WDS_CREATE_PROFILE_SETTINGS: u16 = 0x0027;
pub const QMI_WDS_MODIFY_PROFILE_SETTINGS: u16 = 0x0028;
pub const QMI_WDS_DELETE_PROFILE: u16 = 0x0029;
pub const QMI_WDS_GET_RUNTIME_SETTINGS: u16 = 0x002D;
pub const QMI_WDS_GET_DORMANCY_STATUS: u16 = 0x0030;
pub const QMI_WDS_GET_DEFAULT_PROFILE_NUM: u16 = 0x0049;
pub const QMI_WDS_SET_CLIENT_IP_FAMILY: u16 = 0x004D;
pub const QMI_WDS_EXTENDED_IP_CONFIG_IND: u16 = 0x008C;
pub const QMI_WDS_SET_LTE_ATTACH_PDN_LIST: u16 = 0x0093;
pub const QMI_WDS_GET_LTE_ATTACH_PDN_LIST: u16 = 0x0094;
pub const QMI_WDS_BIND_MUX_DATA_PORT: u16 = 0x00A2;
pub const QMI_WDS_BIND_SUBSCRIPTION: u16 = 0x00AF;

/// IP family preference values for WDS.
pub const WDS_IP_FAMILY_V4: u8 = 0x04;
pub const WDS_IP_FAMILY_V6: u8 = 0x06;

/// Default WDS `GET_RUNTIME_SETTINGS` bitmask:
/// APN (`0x0008`) | DNS (`0x0010`) | IPv4 Addr (`0x0100`) | Gateway (`0x0200`) |
/// P-CSCF (`0x0400`) | MTU (`0x2000`) | Domain/IP Family (`0xC000`).
pub const WDS_RUNTIME_SETTINGS_MASK: u32 = 0x0000_EF18;

// Message IDs — VOICE (0x09)
pub const QMI_VOICE_IND_REGISTER: u16 = 0x0003;
pub const QMI_VOICE_DIAL_CALL: u16 = 0x0020;
pub const QMI_VOICE_END_CALL: u16 = 0x0021;
pub const QMI_VOICE_ANSWER_CALL: u16 = 0x0022;
pub const QMI_VOICE_START_CONT_DTMF: u16 = 0x0029;
pub const QMI_VOICE_STOP_CONT_DTMF: u16 = 0x002A;
pub const QMI_VOICE_ALL_CALL_STATUS_IND: u16 = 0x002E;
pub const QMI_VOICE_GET_ALL_CALL_INFO: u16 = 0x002F;
pub const QMI_VOICE_MANAGE_CALLS: u16 = 0x0031;
pub const QMI_VOICE_SET_SUPS_SERVICE: u16 = 0x0033;
pub const QMI_VOICE_GET_CLIR: u16 = 0x0035;
pub const QMI_VOICE_GET_CLIP: u16 = 0x0036;
pub const QMI_VOICE_GET_CALL_BARRING: u16 = 0x0037;
pub const QMI_VOICE_GET_CALL_FORWARDING: u16 = 0x0038;
pub const QMI_VOICE_GET_CALL_WAITING: u16 = 0x0039;
pub const QMI_VOICE_ORIG_USSD: u16 = 0x003A;
pub const QMI_VOICE_ANSWER_USSD: u16 = 0x003B;
pub const QMI_VOICE_CANCEL_USSD: u16 = 0x003C;
pub const QMI_VOICE_USSD_IND: u16 = 0x003E;
pub const QMI_VOICE_USSD_RELEASE_IND: u16 = 0x003D;
pub const QMI_VOICE_ORIG_USSD_NO_WAIT_IND: u16 = 0x0043;
pub const QMI_VOICE_BIND_SUBSCRIPTION: u16 = 0x0044;

/// QMI Voice USSD DCS constant (`0x01` = ASCII).
pub const VOICE_USSD_DCS_ASCII: u8 = 0x01;

/// Voice call type constant for emergency calls (`0x09`).
pub const VOICE_CALL_TYPE_EMERGENCY: u8 = 0x09;

// Message IDs — WMS (0x05)
pub const QMI_WMS_SET_EVENT_REPORT: u16 = 0x0001;
pub const QMI_WMS_EVENT_REPORT_IND: u16 = 0x0001;
pub const QMI_WMS_RAW_SEND: u16 = 0x0020;
pub const QMI_WMS_SET_ROUTES: u16 = 0x0032;
pub const QMI_WMS_GET_SMSC_ADDRESS: u16 = 0x0034;
pub const QMI_WMS_SET_SMSC_ADDRESS: u16 = 0x0035;
pub const QMI_WMS_SEND_ACK: u16 = 0x0037;
pub const QMI_WMS_IND_REGISTER: u16 = 0x0047;
pub const QMI_WMS_SET_PRIMARY_CLIENT: u16 = 0x0045;
pub const QMI_WMS_BIND_SUBSCRIPTION: u16 = 0x004C;

/// WMS 3GPP (GSM/WCDMA/LTE) SMS raw format (`0x06`, GW_PP) and GW domain (`0x01`).
pub const WMS_FORMAT_3GPP: u8 = 0x06;
pub const WMS_DOMAIN_GW: u8 = 0x01;

/// Decoded 7-byte QMI service frame header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QmiHeader {
    pub ctrl_flags: u8,
    pub txn_id: u16,
    pub msg_id: u16,
    pub tlv_len: u16,
}

impl QmiHeader {
    /// Create a new QMI header.
    #[inline]
    pub const fn new(ctrl_flags: u8, txn_id: u16, msg_id: u16, tlv_len: u16) -> Self {
        Self {
            ctrl_flags,
            txn_id,
            msg_id,
            tlv_len,
        }
    }

    /// Encode this 7-byte header into `out` in little-endian wire order.
    #[inline]
    pub fn encode(&self, out: &mut [u8; QMI_HDR_LEN]) {
        let txn = self.txn_id.to_le_bytes();
        let msg = self.msg_id.to_le_bytes();
        let len = self.tlv_len.to_le_bytes();
        out[0] = self.ctrl_flags;
        out[1] = txn[0];
        out[2] = txn[1];
        out[3] = msg[0];
        out[4] = msg[1];
        out[5] = len[0];
        out[6] = len[1];
    }

    /// Decode a 7-byte little-endian QMI header from `buf`.
    #[inline]
    pub fn decode(buf: &[u8]) -> Option<Self> {
        if buf.len() < QMI_HDR_LEN {
            return None;
        }
        Some(Self {
            ctrl_flags: buf[0],
            txn_id: u16::from_le_bytes([buf[1], buf[2]]),
            msg_id: u16::from_le_bytes([buf[3], buf[4]]),
            tlv_len: u16::from_le_bytes([buf[5], buf[6]]),
        })
    }
}

/// Decode a complete QMI service frame into `(QmiHeader, tlv_payload)`.
///
/// Returns `None` if the buffer is shorter than 7 bytes or shorter than
/// `7 + header.tlv_len`.
#[inline]
pub fn decode_frame(frame: &[u8]) -> Option<(QmiHeader, &[u8])> {
    let hdr = QmiHeader::decode(frame)?;
    let end = QMI_HDR_LEN.checked_add(hdr.tlv_len as usize)?;
    if frame.len() < end {
        return None;
    }
    Some((hdr, &frame[QMI_HDR_LEN..end]))
}

// ---------------------------------------------------------------------------
// Little-Endian Scalar Helpers (NEON/AArch64-friendly unaligned LE loads)
// ---------------------------------------------------------------------------

#[inline]
fn read_u16_le(buf: &[u8], off: usize) -> Option<u16> {
    let slice = buf.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

#[inline]
fn read_i16_le(buf: &[u8], off: usize) -> Option<i16> {
    let slice = buf.get(off..off.checked_add(2)?)?;
    Some(i16::from_le_bytes([slice[0], slice[1]]))
}

#[inline]
fn read_u32_le(buf: &[u8], off: usize) -> Option<u32> {
    let slice = buf.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

// ---------------------------------------------------------------------------
// Zero-Alloc Stack TLV Builder & Heap TLV Builder & Single-Pass TLV Iterator
// ---------------------------------------------------------------------------

/// Zero-allocation stack-buffer QMI service frame & TLV builder.
///
/// Encodes directly into a fixed `[u8; N]` stack array with no heap allocation.
#[derive(Debug, Clone)]
pub struct StackTlvBuilder<const N: usize> {
    buf: [u8; N],
    len: usize,
    overflowed: bool,
}

impl<const N: usize> StackTlvBuilder<N> {
    /// Start building a QMI frame in a stack buffer of size `N`.
    #[inline]
    pub fn new(ctrl_flags: u8, txn_id: u16, msg_id: u16) -> Self {
        let mut buf = [0u8; N];
        let mut overflowed = false;
        if N >= QMI_HDR_LEN {
            let mut hdr = [0u8; QMI_HDR_LEN];
            QmiHeader::new(ctrl_flags, txn_id, msg_id, 0).encode(&mut hdr);
            buf[..QMI_HDR_LEN].copy_from_slice(&hdr);
        } else {
            overflowed = true;
        }
        Self {
            buf,
            len: QMI_HDR_LEN.min(N),
            overflowed,
        }
    }

    /// Start building a QMI request (`QMI_CTRL_REQ`) in a stack buffer.
    #[inline]
    pub fn new_request(txn_id: u16, msg_id: u16) -> Self {
        Self::new(QMI_CTRL_REQ, txn_id, msg_id)
    }

    /// Append a raw TLV `(tag: u8, len: u16 LE, val: &[u8])`.
    #[inline]
    pub fn push_raw(&mut self, tag: u8, val: &[u8]) -> &mut Self {
        let needed = match val.len().checked_add(3) {
            Some(n) => n,
            None => {
                self.overflowed = true;
                return self;
            }
        };
        if self.overflowed || self.len + needed > N || val.len() > u16::MAX as usize {
            self.overflowed = true;
            return self;
        }
        let len_bytes = (val.len() as u16).to_le_bytes();
        self.buf[self.len] = tag;
        self.buf[self.len + 1] = len_bytes[0];
        self.buf[self.len + 2] = len_bytes[1];
        self.buf[self.len + 3..self.len + 3 + val.len()].copy_from_slice(val);
        self.len += needed;
        self
    }

    /// Append a 1-byte `u8` TLV.
    #[inline]
    pub fn push_u8(&mut self, tag: u8, val: u8) -> &mut Self {
        self.push_raw(tag, &[val])
    }

    /// Append a 2-byte little-endian `u16` TLV.
    #[inline]
    pub fn push_u16(&mut self, tag: u8, val: u16) -> &mut Self {
        self.push_raw(tag, &val.to_le_bytes())
    }

    /// Append a 4-byte little-endian `u32` TLV.
    #[inline]
    pub fn push_u32(&mut self, tag: u8, val: u32) -> &mut Self {
        self.push_raw(tag, &val.to_le_bytes())
    }

    /// Finalize the QMI frame in-place and return `Some(&buf[..len])`, or `None` on overflow.
    #[inline]
    pub fn finish_slice(&mut self) -> Option<&[u8]> {
        if self.overflowed || self.len < QMI_HDR_LEN {
            return None;
        }
        let tlv_len = (self.len - QMI_HDR_LEN).min(u16::MAX as usize) as u16;
        let len_bytes = tlv_len.to_le_bytes();
        self.buf[5] = len_bytes[0];
        self.buf[6] = len_bytes[1];
        Some(&self.buf[..self.len])
    }

    /// Finalize and copy into a `Vec<u8>` (convenience bridge for `Vec<u8>` APIs).
    #[inline]
    pub fn finish_vec(&mut self) -> Vec<u8> {
        self.finish_slice().map(|s| s.to_vec()).unwrap_or_default()
    }
}

/// Zero-copy-friendly QMI service frame & TLV builder.
///
/// Pre-reserves the 7-byte header and appends TLVs contiguously so bulk copies
/// lower to wide NEON `ldp`/`stp` / `ldr q` loops on AArch64.
#[derive(Debug, Clone)]
pub struct TlvBuilder {
    buf: Vec<u8>,
}

impl TlvBuilder {
    /// Start building a QMI service frame with the given control flags,
    /// transaction ID, and message ID.
    #[inline]
    pub fn new(ctrl_flags: u8, txn_id: u16, msg_id: u16) -> Self {
        Self::with_capacity(ctrl_flags, txn_id, msg_id, 0)
    }

    /// Start building a QMI request (`ctrl_flags = QMI_CTRL_REQ`) with
    /// pre-allocated TLV capacity.
    #[inline]
    pub fn new_request(txn_id: u16, msg_id: u16, tlv_capacity: usize) -> Self {
        Self::with_capacity(QMI_CTRL_REQ, txn_id, msg_id, tlv_capacity)
    }

    /// Start building a QMI frame with explicit `tlv_capacity` bytes reserved.
    #[inline]
    pub fn with_capacity(ctrl_flags: u8, txn_id: u16, msg_id: u16, tlv_capacity: usize) -> Self {
        let mut buf = Vec::with_capacity(QMI_HDR_LEN.saturating_add(tlv_capacity));
        let mut hdr = [0u8; QMI_HDR_LEN];
        QmiHeader::new(ctrl_flags, txn_id, msg_id, 0).encode(&mut hdr);
        buf.extend_from_slice(&hdr);
        Self { buf }
    }

    /// Append a raw TLV `(tag: u8, len: u16 LE, val: &[u8])`.
    ///
    /// Lengths exceeding `u16::MAX` are truncated to `u16::MAX` to keep wire
    /// framing valid.
    #[inline]
    pub fn push_raw(&mut self, tag: u8, val: &[u8]) -> &mut Self {
        let len = val.len().min(u16::MAX as usize);
        let len_bytes = (len as u16).to_le_bytes();
        self.buf.reserve(3 + len);
        self.buf.push(tag);
        self.buf.extend_from_slice(&len_bytes);
        self.buf.extend_from_slice(&val[..len]);
        self
    }

    /// Append a 1-byte `u8` TLV.
    #[inline]
    pub fn push_u8(&mut self, tag: u8, val: u8) -> &mut Self {
        self.push_raw(tag, &[val])
    }

    /// Append a 2-byte little-endian `u16` TLV.
    #[inline]
    pub fn push_u16(&mut self, tag: u8, val: u16) -> &mut Self {
        self.push_raw(tag, &val.to_le_bytes())
    }

    /// Append a 4-byte little-endian `u32` TLV.
    #[inline]
    pub fn push_u32(&mut self, tag: u8, val: u32) -> &mut Self {
        self.push_raw(tag, &val.to_le_bytes())
    }

    /// Append an 8-byte little-endian `u64` TLV.
    #[inline]
    pub fn push_u64(&mut self, tag: u8, val: u64) -> &mut Self {
        self.push_raw(tag, &val.to_le_bytes())
    }

    /// Append a UTF-8/ASCII string TLV (raw bytes, no NUL terminator).
    #[inline]
    pub fn push_str(&mut self, tag: u8, val: &str) -> &mut Self {
        self.push_raw(tag, val.as_bytes())
    }

    /// Finalize the QMI frame by patching `tlv_len` in the 7-byte header and
    /// returning the serialized bytes.
    #[inline]
    pub fn finish(mut self) -> Vec<u8> {
        let tlv_len = self.buf.len().saturating_sub(QMI_HDR_LEN).min(u16::MAX as usize) as u16;
        let len_bytes = tlv_len.to_le_bytes();
        self.buf[5] = len_bytes[0];
        self.buf[6] = len_bytes[1];
        self.buf
    }
}

/// Single-pass zero-copy iterator over `(tag, value)` pairs in a QMI TLV payload.
///
/// Safely terminates on truncated or malformed TLV headers without panicking.
#[derive(Debug, Clone, Copy)]
pub struct TlvIter<'a> {
    payload: &'a [u8],
    off: usize,
}

impl<'a> TlvIter<'a> {
    #[inline]
    pub const fn new(payload: &'a [u8]) -> Self {
        Self { payload, off: 0 }
    }
}

impl<'a> Iterator for TlvIter<'a> {
    type Item = (u8, &'a [u8]);

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        if self.off + 3 > self.payload.len() {
            return None;
        }
        let tag = self.payload[self.off];
        let len = u16::from_le_bytes([self.payload[self.off + 1], self.payload[self.off + 2]])
            as usize;
        let val_start = self.off + 3;
        let val_end = val_start.checked_add(len)?;
        if val_end > self.payload.len() {
            self.off = self.payload.len();
            return None;
        }
        self.off = val_end;
        Some((tag, &self.payload[val_start..val_end]))
    }
}

/// Find the first TLV matching `tag` within a QMI TLV payload slice.
///
/// Safely stops and returns `None` on truncated or malformed TLV headers.
#[inline]
pub fn find_tlv(payload: &[u8], tag: u8) -> Option<&[u8]> {
    for (cur_tag, val) in TlvIter::new(payload) {
        if cur_tag == tag {
            return Some(val);
        }
    }
    None
}

/// Parse the standard QMI Result TLV (`0x02`) into `(result, error)`.
///
/// Returns `None` if TLV `0x02` is absent or shorter than 4 bytes.
#[inline]
pub fn parse_qmi_result(payload: &[u8]) -> Option<(u16, u16)> {
    let val = find_tlv(payload, QMI_TLV_RESULT)?;
    if val.len() != 4 {
        return None;
    }
    let result = read_u16_le(val, 0)?;
    let error = read_u16_le(val, 2)?;
    Some((result, error))
}

/// Returns `true` if TLV `0x02` is absent or reports `QMI_RESULT_SUCCESS`.
#[inline]
fn result_ok_or_absent(payload: &[u8]) -> bool {
    match parse_qmi_result(payload) {
        Some((res, _)) => res == QMI_RESULT_SUCCESS,
        None => true,
    }
}

// ---------------------------------------------------------------------------
// DMS (Device Management Service — 0x02)
// ---------------------------------------------------------------------------

/// Decoded serial numbers from `DMS_GET_DEVICE_SERIAL_NUMBERS` (`0x0025`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DmsSerialNumbers {
    /// TLV `0x10`: Electronic Serial Number (ESN).
    pub esn: Option<String>,
    /// TLV `0x11`: International Mobile Equipment Identity (IMEI).
    pub imei: Option<String>,
    /// TLV `0x12`: Mobile Equipment Identifier (MEID).
    pub meid: Option<String>,
    /// TLV `0x13`: IMEI Software Version Number (IMEI_SVN).
    pub imei_svn: Option<String>,
}

/// Decoded `DMS_GET_OPERATING_MODE` (`0x002D`) response fields per `dms_qmi_idl_service_object_v01`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DmsOperatingModeInfo {
    /// Mandatory TLV `0x01`: operating mode (`0x00` = ONLINE, `0x01` = LOW_POWER, etc.).
    pub operating_mode: u8,
    /// Optional TLV `0x10`: offline reason bitmask (`u16` LE).
    pub offline_reason: Option<u16>,
    /// Optional TLV `0x11`: hardware controlled mode (`u8`).
    pub hardware_controlled_mode: Option<u8>,
}

/// Encode `DMS_SET_EVENT_REPORT` (`0x0001`) request (`TLV 0x14`: `report_operating_mode`).
pub fn encode_dms_set_event_report(txn: u16, report_op_mode: bool) -> Vec<u8> {
    let mut b = StackTlvBuilder::<16>::new_request(txn, QMI_DMS_SET_EVENT_REPORT);
    b.push_u8(0x14, u8::from(report_op_mode));
    b.finish_vec()
}

/// Encode `DMS_INDICATION_REGISTER` (`0x0003`) request (`TLV 0x10`: `report_psm_status`).
pub fn encode_dms_indication_register(txn: u16) -> Vec<u8> {
    let mut b = StackTlvBuilder::<16>::new_request(txn, QMI_DMS_INDICATION_REGISTER);
    b.push_u8(0x10, 1);
    b.finish_vec()
}

/// Encode `DMS_GET_OPERATING_MODE` (`0x002D`) request.
pub fn encode_dms_get_operating_mode(txn: u16) -> Vec<u8> {
    StackTlvBuilder::<QMI_HDR_LEN>::new_request(txn, QMI_DMS_GET_OPERATING_MODE).finish_vec()
}

/// Encode `DMS_SET_OPERATING_MODE` (`0x002E`) request.
///
/// Common modes: `DMS_OP_MODE_ONLINE` (`0x00`), `DMS_OP_MODE_LOW_POWER` (`0x01`),
/// `DMS_OP_MODE_SHUTDOWN` (`0x05`).
pub fn encode_dms_set_operating_mode(txn: u16, mode: u8) -> Vec<u8> {
    let mut b = StackTlvBuilder::<16>::new_request(txn, QMI_DMS_SET_OPERATING_MODE);
    b.push_u8(0x01, mode);
    b.finish_vec()
}

/// Decode `DMS_GET_OPERATING_MODE` (`0x002D`) response (`TLV 0x01`, optional `TLV 0x10`
/// `offline_reason: u16 LE`, optional `TLV 0x11` `hardware_controlled_mode: u8`).
pub fn decode_dms_operating_mode_info(payload: &[u8]) -> Option<DmsOperatingModeInfo> {
    if !result_ok_or_absent(payload) {
        return None;
    }
    let operating_mode = find_tlv(payload, 0x01)?.first().copied()?;
    let offline_reason = find_tlv(payload, 0x10).and_then(|v| read_u16_le(v, 0));
    let hardware_controlled_mode = find_tlv(payload, 0x11).and_then(|v| v.first().copied());
    Some(DmsOperatingModeInfo {
        operating_mode,
        offline_reason,
        hardware_controlled_mode,
    })
}

/// Decode operating mode (`TLV 0x01`) from a `DMS_GET_OPERATING_MODE` response payload.
pub fn decode_dms_operating_mode(payload: &[u8]) -> Option<u8> {
    decode_dms_operating_mode_info(payload).map(|info| info.operating_mode)
}

/// Encode `DMS_BIND_SUBSCRIPTION` (`0x0054`) request (TLV `0x01: u32 = subs_type`,
/// `1 = PRIMARY`, `2 = SECONDARY`, `3 = TERTIARY`).
pub fn encode_dms_bind_subscription(txn: u16, slot: u32) -> Vec<u8> {
    let mut b = StackTlvBuilder::<16>::new_request(txn, QMI_DMS_BIND_SUBSCRIPTION);
    b.push_u32(0x01, slot);
    b.finish_vec()
}

/// Encode `DMS_SET_DEVICE_STATE_IND_REG` (`0x005E`) request (opt `TLV 0x10: u8`).
pub fn encode_dms_set_device_state_ind_reg(txn: u16, enable: bool) -> Vec<u8> {
    let mut b = StackTlvBuilder::<16>::new_request(txn, QMI_DMS_SET_DEVICE_STATE_IND_REG);
    b.push_u8(0x10, u8::from(enable));
    b.finish_vec()
}

/// Encode `DMS_SET_AP_VERSION` (`0x0069`) request (opt `TLV 0x11` string, max 60 bytes).
pub fn encode_dms_set_ap_version(txn: u16, version: &str) -> Vec<u8> {
    let bytes = version.as_bytes();
    let take = bytes.len().min(60);
    let mut b = TlvBuilder::new_request(txn, QMI_DMS_SET_AP_VERSION, 3 + take);
    b.push_raw(0x11, &bytes[..take]);
    b.finish()
}

/// Encode `DMS_SET_AP_SW_VERSION` (`0x0056`) request (mand `TLV 0x01` string, max 32 bytes).
pub fn encode_dms_set_ap_sw_version(txn: u16, version: &str) -> Vec<u8> {
    let bytes = version.as_bytes();
    let take = bytes.len().min(32);
    let mut b = TlvBuilder::new_request(txn, QMI_DMS_SET_AP_SW_VERSION, 3 + take);
    b.push_raw(0x01, &bytes[..take]);
    b.finish()
}

/// Encode `DMS_GET_DEVICE_STATE` (`0x007C`) request (empty payload).
pub fn encode_dms_get_device_state(txn: u16) -> Vec<u8> {
    StackTlvBuilder::<QMI_HDR_LEN>::new_request(txn, QMI_DMS_GET_DEVICE_STATE).finish_vec()
}

/// Decode `DMS_GET_DEVICE_STATE` (`0x007C`) response (`TLV 0x10: u32_le init_state`,
/// `TLV 0x11: u32_le fail_reason`).
pub fn decode_dms_get_device_state(payload: &[u8]) -> Option<(Option<u32>, Option<u32>)> {
    if !result_ok_or_absent(payload) {
        return None;
    }
    let init_state = find_tlv(payload, 0x10).and_then(|v| read_u32_le(v, 0));
    let fail_reason = find_tlv(payload, 0x11).and_then(|v| read_u32_le(v, 0));
    Some((init_state, fail_reason))
}

/// Decode optional `op_mode_fail_reason` (`TLV 0x10: u32_le`) from a
/// `DMS_SET_OPERATING_MODE` (`0x002E`) response payload.
pub fn decode_dms_set_operating_mode_fail_reason(payload: &[u8]) -> Option<u32> {
    find_tlv(payload, 0x10).and_then(|v| read_u32_le(v, 0))
}

/// Decode `operating_mode` (`TLV 0x14: u8`) from a `DMS_EVENT_REPORT_IND` (`0x0001`)
/// indication payload (verified in `libqmiservices.so`; `TLV 0x13` is `activation_state`).
pub fn decode_dms_event_report_ind(payload: &[u8]) -> Option<u8> {
    find_tlv(payload, 0x14).and_then(|v| v.first().copied())
}

/// Encode `DMS_GET_DEVICE_REV_ID` (`0x0023`) request.
pub fn encode_dms_get_device_rev(txn: u16) -> Vec<u8> {
    StackTlvBuilder::<QMI_HDR_LEN>::new_request(txn, QMI_DMS_GET_DEVICE_REV_ID).finish_vec()
}

/// Encode `DMS_GET_SW_VERSION` (`0x0051`) request.
pub fn encode_dms_get_sw_version(txn: u16) -> Vec<u8> {
    StackTlvBuilder::<QMI_HDR_LEN>::new_request(txn, QMI_DMS_GET_SW_VERSION).finish_vec()
}

/// Encode `DMS_GET_DEVICE_SERIAL_NUMBERS` (`0x0025`) request.
pub fn encode_dms_get_serial_numbers(txn: u16) -> Vec<u8> {
    StackTlvBuilder::<QMI_HDR_LEN>::new_request(txn, QMI_DMS_GET_DEVICE_SERIAL_NUMBERS).finish_vec()
}

#[inline]
fn decode_clean_serial_tlv(raw: &[u8]) -> Option<String> {
    if core::str::from_utf8(raw).is_err() && raw.iter().all(|&b| b >= 0x80) {
        return None;
    }
    let s = trim_ascii_modem_str(raw);
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

/// Decode all serial numbers (`ESN 0x10`, `IMEI 0x11`, `MEID 0x12`, `IMEI_SVN 0x13`)
/// in a single pass using `trim_ascii_modem_str`.
pub fn decode_dms_serial_numbers(payload: &[u8]) -> Option<DmsSerialNumbers> {
    if !result_ok_or_absent(payload) {
        return None;
    }
    let mut out = DmsSerialNumbers::default();
    for (tag, val) in TlvIter::new(payload) {
        match tag {
            0x10 => out.esn = decode_clean_serial_tlv(val),
            0x11 => out.imei = decode_clean_serial_tlv(val),
            0x12 => out.meid = decode_clean_serial_tlv(val),
            0x13 => out.imei_svn = decode_clean_serial_tlv(val),
            _ => {}
        }
    }
    Some(out)
}

/// Decode the device IMEI (`TLV 0x11`) from a `DMS_GET_DEVICE_SERIAL_NUMBERS`
/// response payload using `trim_ascii_modem_str`.
pub fn decode_dms_imei(payload: &[u8]) -> Option<String> {
    if !result_ok_or_absent(payload) {
        return None;
    }
    let raw = find_tlv(payload, 0x11)?;
    decode_clean_serial_tlv(raw)
}

// ---------------------------------------------------------------------------
// NAS (Network Access Service — 0x03)
// ---------------------------------------------------------------------------

/// Multi-RAT signal strength snapshot decoded from `NAS_GET_SIG_INFO` (`0x004F`)
/// or `NAS_SIG_INFO_IND` (`0x0051`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SignalSample {
    /// GSM RSSI in dBm (TLV `0x12`).
    pub gsm_rssi: Option<i8>,
    /// WCDMA RSSI in dBm (TLV `0x13`, byte 0).
    pub wcdma_rssi: Option<i8>,
    /// WCDMA Ec/Io in -0.5 dB units (TLV `0x13`, bytes 1..3).
    pub wcdma_ecio: Option<i16>,
    /// LTE RSSI in dBm (TLV `0x14`, byte 0).
    pub lte_rssi: Option<i8>,
    /// LTE RSRQ in dB (TLV `0x14`, byte 1).
    pub lte_rsrq: Option<i8>,
    /// LTE RSRP in dBm (TLV `0x14`, bytes 2..4).
    pub lte_rsrp: Option<i16>,
    /// LTE SNR in 0.1 dB units (TLV `0x14`, bytes 4..6).
    pub lte_snr: Option<i16>,
    /// 5G NR RSRP in dBm (TLV `0x17`, bytes 0..2).
    pub nr5g_rsrp: Option<i16>,
    /// 5G NR SNR in 0.1 dB units (TLV `0x17`, bytes 2..4).
    pub nr5g_snr: Option<i16>,
    /// 5G NR RSRQ in dB (TLV `0x18`, bytes 0..2).
    pub nr5g_rsrq: Option<i16>,
}

/// Decoded LTE/NR5G system info from `NAS_GET_SYS_INFO` (`0x004D`) / `NAS_SYS_INFO_IND` (`0x004E`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct NasSysInfo {
    /// LTE service status (`TLV 0x12`, byte 0).
    pub lte_srv_status: Option<u8>,
    /// LTE TAC (`TLV 0x18`, when valid).
    pub lte_tac: Option<u16>,
    /// LTE Cell ID (`TLV 0x18`, when valid).
    pub lte_cell_id: Option<u32>,
    /// NR5G service status (`TLV 0x4E`, byte 0).
    pub nr5g_srv_status: Option<u8>,
    /// NR5G true service status (`TLV 0x4E`, byte 1).
    pub nr5g_true_srv_status: Option<u8>,
    /// EN-DC available (`TLV 0x5C` / `0x62` / `0x63`).
    pub endc_available: Option<bool>,
    /// DCNR restricted (`TLV 0x5D` / `0x64` / `0x65`).
    pub dcnr_restricted: Option<bool>,
    /// VoPS supported (`TLV 0x5B` / `0x67` / `0x68`).
    pub vops_supported: Option<bool>,
    /// NR5G TAC (`TLV 0x4F` / `0x5E`, when present).
    pub nr5g_tac: Option<u32>,
}

/// Decoded PLMN name from `NAS_GET_PLMN_NAME` (`0x003E`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NasPlmnName {
    pub spn: Option<String>,
    pub short_name: Option<String>,
    pub long_name: Option<String>,
}

/// Decoded cell location snapshot from `NAS_GET_CELL_LOCATION_INFO` (`0x0043`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct NasCellLocationInfo {
    /// LTE physical cell ID (`TLV 0x13`).
    pub lte_pci: Option<u16>,
    /// LTE EARFCN (`TLV 0x13`).
    pub lte_earfcn: Option<u32>,
    /// LTE TAC (`TLV 0x13`).
    pub lte_tac: Option<u16>,
    /// NR5G physical cell ID (`TLV 0x28` / `0x29`).
    pub nr5g_pci: Option<u16>,
    /// NR5G ARFCN (`TLV 0x28` / `0x29`).
    pub nr5g_arfcn: Option<u32>,
}

/// Encode `NAS_GET_SERVING_SYSTEM` (`0x0024`) request.
pub fn encode_nas_get_serving_system(txn: u16) -> Vec<u8> {
    StackTlvBuilder::<QMI_HDR_LEN>::new_request(txn, QMI_NAS_GET_SERVING_SYSTEM).finish_vec()
}

/// Encode `NAS_BIND_SUBSCRIPTION` (`0x0045`) request (TLV `0x01: u8 = subs_type`,
/// `0 = PRIMARY`, `1 = SECONDARY`, `2 = TERTIARY`).
pub fn encode_nas_bind_subscription(txn: u16, subs_type: u8) -> Vec<u8> {
    let mut b = StackTlvBuilder::<16>::new_request(txn, QMI_NAS_BIND_SUBSCRIPTION);
    b.push_u8(0x01, subs_type);
    b.finish_vec()
}

/// Encode `NAS_INDICATION_REGISTER` (`0x0003`) request driven by an Android
/// `IndicationFilter` bitmask:
/// - bit 0 (`0x01`): TLV `0x18` (`reg_sig_info`)
/// - bit 1 (`0x02`): TLV `0x13` (`reg_sys_info`)
/// - bit 4 (`0x10`): TLV `0x20` (`rf_band_info`) + TLV `0x28` (`lte_cphy_ca`)
pub fn encode_nas_indication_register_filter(txn: u16, filter_mask: u32) -> Vec<u8> {
    let reg_sig = u8::from((filter_mask & (1 << 0)) != 0);
    let reg_sys = u8::from((filter_mask & (1 << 1)) != 0);
    let reg_phy = u8::from((filter_mask & (1 << 4)) != 0);

    let mut b = StackTlvBuilder::<32>::new_request(txn, QMI_NAS_INDICATION_REGISTER);
    b.push_u8(0x13, reg_sys);
    b.push_u8(0x18, reg_sig);
    b.push_u8(0x20, reg_phy);
    b.push_u8(0x28, reg_phy);
    b.finish_vec()
}

/// Entry from `NAS_PERFORM_NETWORK_SCAN` (`0x0021`) TLV `0x10` (`3gpp_network_info`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NasNetworkInfo {
    pub mcc: u16,
    pub mnc: u16,
    pub network_status: u8,
    pub description: String,
}

/// Entry from `NAS_PERFORM_NETWORK_SCAN` (`0x0021`) TLV `0x11` (`network_rat`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct NasNetworkRat {
    pub mcc: u16,
    pub mnc: u16,
    pub rat: u8,
}

/// Decoded `NAS_PERFORM_NETWORK_SCAN` (`0x0021`) response.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NasNetworkScanResp {
    pub networks: Vec<NasNetworkInfo>,
    pub rats: Vec<NasNetworkRat>,
}

/// Encode `NAS_PERFORM_NETWORK_SCAN` (`0x0021`) request.
///
/// Optional TLV `0x10` (`network_type`: `0x07` = GSM|UMTS|LTE, `0x17` = incl. NR5G,
/// or `None` for default scan).
pub fn encode_nas_perform_network_scan(txn: u16, network_type: Option<u8>) -> Vec<u8> {
    let mut b = StackTlvBuilder::<16>::new_request(txn, QMI_NAS_PERFORM_NETWORK_SCAN);
    if let Some(nt) = network_type {
        b.push_u8(0x10, nt);
    }
    b.finish_vec()
}

/// Parse `NAS_PERFORM_NETWORK_SCAN` (`0x0021`) response payload.
///
/// Decodes TLV `0x10` (`3gpp_network_info` array: `u16 count`, entries of
/// `u16 mcc, u16 mnc, u8 network_status, u8 desc_len, char desc[]`) and
/// TLV `0x11` (`network_rat` array: `u16 count`, entries of `u16 mcc, u16 mnc, u8 rat`).
pub fn parse_nas_network_scan_resp(payload: &[u8]) -> Option<NasNetworkScanResp> {
    if !result_ok_or_absent(payload) {
        return None;
    }
    let mut resp = NasNetworkScanResp::default();
    for (tag, v) in TlvIter::new(payload) {
        match tag {
            0x10 if v.len() >= 2 => {
                let count = read_u16_le(v, 0)? as usize;
                let mut off = 2usize;
                resp.networks.reserve(count.min(64));
                for _ in 0..count {
                    if off + 6 > v.len() {
                        return None;
                    }
                    let mcc = read_u16_le(v, off)?;
                    let mnc = read_u16_le(v, off + 2)?;
                    let network_status = v[off + 4];
                    let desc_len = v[off + 5] as usize;
                    off += 6;
                    let desc_end = off.checked_add(desc_len)?;
                    let desc_slice = v.get(off..desc_end)?;
                    off = desc_end;
                    resp.networks.push(NasNetworkInfo {
                        mcc,
                        mnc,
                        network_status,
                        description: String::from_utf8_lossy(desc_slice).into_owned(),
                    });
                }
            }
            0x11 if v.len() >= 2 => {
                let count = read_u16_le(v, 0)? as usize;
                let mut off = 2usize;
                resp.rats.reserve(count.min(64));
                for _ in 0..count {
                    if off + 5 > v.len() {
                        return None;
                    }
                    let mcc = read_u16_le(v, off)?;
                    let mnc = read_u16_le(v, off + 2)?;
                    let rat = v[off + 4];
                    off += 5;
                    resp.rats.push(NasNetworkRat { mcc, mnc, rat });
                }
            }
            _ => {}
        }
    }
    Some(resp)
}

/// QMI `NAS_INITIATE_NETWORK_REGISTER` (`0x0022`) message ID.
pub const QMI_NAS_INITIATE_NETWORK_REGISTER: u16 = 0x0022;

/// Encode `NAS_INITIATE_NETWORK_REGISTER` (`0x0022`) request.
///
/// - `reg_action`: `1` = AUTOMATIC, `2` = MANUAL.
/// - `manual_info`: `Some((mcc, mnc, rat))` when `reg_action == 2` (`rat`: `4=GSM, 5=UMTS, 8=LTE, 12=NR5G`).
pub fn encode_nas_initiate_network_register(
    txn: u16,
    reg_action: u8,
    manual_info: Option<(u16, u16, u8)>,
) -> Vec<u8> {
    encode_nas_initiate_network_register_full(txn, reg_action, manual_info, Some(1), None)
}

/// Encode `NAS_INITIATE_NETWORK_REGISTER` (`0x0022`) request with optional
/// `change_duration` (`TLV 0x11`) and `mnc_includes_pcs_digit` (`TLV 0x12`).
pub fn encode_nas_initiate_network_register_full(
    txn: u16,
    reg_action: u8,
    manual_info: Option<(u16, u16, u8)>,
    change_duration: Option<u8>,
    mnc_includes_pcs_digit: Option<u8>,
) -> Vec<u8> {
    let mut b = StackTlvBuilder::<32>::new_request(txn, QMI_NAS_INITIATE_NETWORK_REGISTER);
    b.push_u8(0x01, reg_action);
    if let Some((mcc, mnc, rat)) = manual_info {
        let mut info = [0u8; 5];
        info[0..2].copy_from_slice(&mcc.to_le_bytes());
        info[2..4].copy_from_slice(&mnc.to_le_bytes());
        info[4] = rat;
        b.push_raw(0x10, &info);
    }
    if let Some(dur) = change_duration {
        b.push_u8(0x11, dur);
    }
    if let Some(pcs) = mnc_includes_pcs_digit {
        b.push_u8(0x12, pcs);
    }
    b.finish_vec()
}

/// Encode `NAS_SET_SYSTEM_SELECTION_PREFERENCE` (`0x0033`) with `net_sel_pref` (TLV `0x16`)
/// and permanent `change_duration` (TLV `0x17 = 1`).
pub fn encode_nas_set_net_sel_pref(txn: u16, is_manual: bool, mcc: u16, mnc: u16) -> Vec<u8> {
    let mut pref = [0u8; 5];
    pref[0] = u8::from(is_manual);
    pref[1..3].copy_from_slice(&mcc.to_le_bytes());
    pref[3..5].copy_from_slice(&mnc.to_le_bytes());
    let mut b = StackTlvBuilder::<32>::new_request(txn, QMI_NAS_SET_SYSTEM_SELECTION_PREFERENCE);
    b.push_raw(0x16, &pref);
    b.push_u8(0x17, 1); // permanent
    b.finish_vec()
}

/// Encode `NAS_GET_SYS_INFO` (`0x004D`) request.
pub fn encode_nas_get_sys_info(txn: u16) -> Vec<u8> {
    StackTlvBuilder::<QMI_HDR_LEN>::new_request(txn, QMI_NAS_GET_SYS_INFO).finish_vec()
}

/// Encode `NAS_GET_SIG_INFO` (`0x004F`) request.
pub fn encode_nas_get_sig_info(txn: u16) -> Vec<u8> {
    StackTlvBuilder::<QMI_HDR_LEN>::new_request(txn, QMI_NAS_GET_SIG_INFO).finish_vec()
}

/// Encode `NAS_GET_CELL_LOCATION_INFO` (`0x0043`) request.
pub fn encode_nas_get_cell_location_info(txn: u16) -> Vec<u8> {
    StackTlvBuilder::<QMI_HDR_LEN>::new_request(txn, QMI_NAS_GET_CELL_LOCATION_INFO).finish_vec()
}

/// Encode `NAS_GET_SYSTEM_SELECTION_PREFERENCE` (`0x0034`) request.
pub fn encode_nas_get_system_selection_pref(txn: u16) -> Vec<u8> {
    StackTlvBuilder::<QMI_HDR_LEN>::new_request(txn, QMI_NAS_GET_SYSTEM_SELECTION_PREFERENCE)
        .finish_vec()
}

/// Decoded `NAS_GET_SYSTEM_SELECTION_PREFERENCE` (`0x0034`) response.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct NasSystemSelectionPref {
    /// TLV `0x11`: mode preference bitmask (`u16`).
    pub mode_pref: Option<u16>,
    /// TLV `0x16`: network selection preference (`u8`: `0 = AUTO, 1 = MANUAL`).
    pub net_sel_pref: Option<u8>,
    /// TLV `0x2B`: 5G NR disable mode (`u32`: `0 = NONE, 1 = SA_DISABLED, 2 = NSA_DISABLED`).
    pub nr5g_disable_mode: Option<u32>,
}

/// Encode `NAS_SET_SYSTEM_SELECTION_PREFERENCE` (`0x0033`) request.
///
/// `mode_pref` uses QMI NAS bitmask (e.g. `NAS_MODE_PREF_NR5G = 0x0040`).
/// Uses TLV `0x17` (`change_duration`, `0 = POWER_CYCLE, 1 = PERMANENT`) and TLV `0x2E`
/// (`nr5g_disable_mode`: `u32`, `0 = NONE` when NR5G enabled, `3 = SA_NSA` otherwise).
pub fn encode_nas_set_system_selection_pref(
    txn: u16,
    mode_pref: u16,
    change_duration: Option<u8>,
) -> Vec<u8> {
    let nr5g_disable = if (mode_pref & NAS_MODE_PREF_NR5G) != 0 {
        0u32
    } else {
        3u32
    };
    encode_nas_set_system_selection_pref_with_nr5g_disable(
        txn,
        mode_pref,
        change_duration,
        Some(nr5g_disable),
    )
}

/// Encode `NAS_SET_SYSTEM_SELECTION_PREFERENCE` (`0x0033`) request with explicit
/// `nr5g_disable_mode` (`TLV 0x2E`: `u32`, `0 = NONE, 1 = SA_DISABLED, 2 = NSA_DISABLED`).
pub fn encode_nas_set_system_selection_pref_with_nr5g_disable(
    txn: u16,
    mode_pref: u16,
    change_duration: Option<u8>,
    nr5g_disable_mode: Option<u32>,
) -> Vec<u8> {
    let mut b = StackTlvBuilder::<32>::new_request(txn, QMI_NAS_SET_SYSTEM_SELECTION_PREFERENCE);
    b.push_u16(0x11, mode_pref);
    if let Some(dur) = change_duration {
        b.push_u8(0x17, dur);
    }
    if let Some(disable_mode) = nr5g_disable_mode {
        b.push_u32(0x2E, disable_mode);
    }
    b.finish_vec()
}

/// Decode `mode_pref` (`TLV 0x11`) from `NAS_GET_SYSTEM_SELECTION_PREFERENCE` (`0x0034`).
pub fn decode_nas_system_selection_pref(payload: &[u8]) -> Option<u16> {
    if !result_ok_or_absent(payload) {
        return None;
    }
    let v = find_tlv(payload, 0x11)?;
    read_u16_le(v, 0)
}

/// Decode `NAS_GET_SYSTEM_SELECTION_PREFERENCE` (`0x0034`) response TLVs
/// (`0x11 mode_pref`, `0x16 net_sel_pref`, `0x2B nr5g_disable_mode`).
pub fn decode_nas_system_selection_pref_full(payload: &[u8]) -> Option<NasSystemSelectionPref> {
    if !result_ok_or_absent(payload) {
        return None;
    }
    let mut pref = NasSystemSelectionPref::default();
    for (tag, v) in TlvIter::new(payload) {
        match tag {
            0x11 => pref.mode_pref = read_u16_le(v, 0),
            0x16 => pref.net_sel_pref = v.first().copied(),
            0x2B => pref.nr5g_disable_mode = read_u32_le(v, 0),
            _ => {}
        }
    }
    Some(pref)
}

/// Encode `NAS_SET_ENDC_CONFIG` (`0x00E7`) request (TLV `0x01: u8 = 1 enable / 0 disable`).
pub fn encode_nas_set_endc_config(txn: u16, enable: bool) -> Vec<u8> {
    let mut b = StackTlvBuilder::<16>::new_request(txn, QMI_NAS_SET_ENDC_CONFIG);
    b.push_u8(0x01, u8::from(enable));
    b.finish_vec()
}

/// Encode `NAS_GET_ENDC_CONFIG` (`0x00E8`) request.
pub fn encode_nas_get_endc_config(txn: u16) -> Vec<u8> {
    StackTlvBuilder::<QMI_HDR_LEN>::new_request(txn, QMI_NAS_GET_ENDC_CONFIG).finish_vec()
}

/// Decode `NAS_GET_ENDC_CONFIG` (`0x00E8`) response (`TLV 0x10: u8`).
pub fn decode_nas_get_endc_config(payload: &[u8]) -> Option<bool> {
    if !result_ok_or_absent(payload) {
        return None;
    }
    find_tlv(payload, 0x10)
        .or_else(|| find_tlv(payload, 0x01))
        .and_then(|v| v.first().copied())
        .map(|b| b != 0)
}

/// Encode `NAS_GET_PLMN_NAME` (`0x003E`) request for `(mcc, mnc)`.
pub fn encode_nas_get_plmn_name(txn: u16, mcc: u16, mnc: u16) -> Vec<u8> {
    let mut plmn = [0u8; 4];
    plmn[0..2].copy_from_slice(&mcc.to_le_bytes());
    plmn[2..4].copy_from_slice(&mnc.to_le_bytes());
    let mut b = StackTlvBuilder::<24>::new_request(txn, QMI_NAS_GET_PLMN_NAME);
    b.push_raw(0x01, &plmn);
    b.push_u8(0x10, 1);
    b.finish_vec()
}

/// Decode `NAS_GET_PLMN_NAME` (`0x003E`) response (`TLV 0x10` EONS PLMN name).
pub fn decode_nas_plmn_name(payload: &[u8]) -> Option<NasPlmnName> {
    if !result_ok_or_absent(payload) {
        return None;
    }
    let v = find_tlv(payload, 0x10)?;
    if v.len() < 2 {
        return None;
    }
    let mut off = 1usize; // skip spn_enc
    let spn_len = v[off] as usize;
    off += 1;
    let spn = v
        .get(off..off.checked_add(spn_len)?)
        .and_then(|s| core::str::from_utf8(s).ok())
        .filter(|s| !s.is_empty())
        .map(String::from);
    off += spn_len;

    let mut short_name = None;
    if off + 4 <= v.len() {
        off += 3; // short_name_enc, ci, spare_bits
        let short_len = v[off] as usize;
        off += 1;
        if let Some(s) = v.get(off..off + short_len) {
            if let Ok(text) = core::str::from_utf8(s) {
                if !text.is_empty() {
                    short_name = Some(String::from(text));
                }
            }
            off += short_len;
        }
    }

    let mut long_name = None;
    if off + 4 <= v.len() {
        off += 3; // long_name_enc, ci, spare_bits
        let long_len = v[off] as usize;
        off += 1;
        if let Some(s) = v.get(off..off + long_len) {
            if let Ok(text) = core::str::from_utf8(s) {
                if !text.is_empty() {
                    long_name = Some(String::from(text));
                }
            }
        }
    }

    Some(NasPlmnName {
        spn,
        short_name,
        long_name,
    })
}

/// Single-pass decode of LTE, 5G NR, WCDMA, and GSM signal metrics from
/// `NAS_GET_SIG_INFO` (`0x004F`) or `NAS_SIG_INFO_IND` (`0x0051`).
pub fn decode_nas_sig_info(payload: &[u8]) -> SignalSample {
    let mut sample = SignalSample::default();
    if !result_ok_or_absent(payload) {
        return sample;
    }

    for (tag, v) in TlvIter::new(payload) {
        match tag {
            // TLV 0x12: GSM RSSI (i8)
            0x12 => {
                if let Some(&b) = v.first() {
                    sample.gsm_rssi = Some(b as i8);
                }
            }
            // TLV 0x13: WCDMA RSSI (i8) + Ec/Io (i16 LE)
            0x13 => {
                if v.len() >= 3 {
                    sample.wcdma_rssi = Some(v[0] as i8);
                    sample.wcdma_ecio = read_i16_le(v, 1);
                } else if let Some(&b) = v.first() {
                    sample.wcdma_rssi = Some(b as i8);
                }
            }
            // TLV 0x14: LTE RSSI (i8) + RSRQ (i8) + RSRP (i16 LE) + SNR (i16 LE)
            0x14 => {
                if v.len() >= 6 {
                    sample.lte_rssi = Some(v[0] as i8);
                    sample.lte_rsrq = Some(v[1] as i8);
                    sample.lte_rsrp = read_i16_le(v, 2);
                    sample.lte_snr = read_i16_le(v, 4);
                }
            }
            // TLV 0x17: NR5G RSRP (i16 LE) + SNR (i16 LE)
            0x17 => {
                if v.len() >= 4 {
                    sample.nr5g_rsrp = read_i16_le(v, 0);
                    sample.nr5g_snr = read_i16_le(v, 2);
                }
            }
            // TLV 0x18: NR5G RSRQ (i16 LE)
            0x18 => {
                if v.len() >= 2 {
                    sample.nr5g_rsrq = read_i16_le(v, 0);
                }
            }
            _ => {}
        }
    }

    sample
}

/// Single-pass decode of LTE and NR5G/ENDC/DCNR/VOPS system info (`0x004D` / `0x004E`).
pub fn decode_nas_sys_info(payload: &[u8]) -> NasSysInfo {
    let mut info = NasSysInfo::default();
    if !result_ok_or_absent(payload) {
        return info;
    }

    for (tag, v) in TlvIter::new(payload) {
        match tag {
            // LTE service status info (TLV 0x14; 0x12 is GSM)
            0x14 if !v.is_empty() => {
                info.lte_srv_status = Some(v[0]);
            }
            // LTE sys info (TLV 0x19; 0x18 is WCDMA)
            0x19 if v.len() >= 16 => {
                if v[11] != 0 {
                    info.lte_cell_id = read_u32_le(v, 12);
                }
                if v.len() >= 29 && v[26] != 0 {
                    info.lte_tac = read_u16_le(v, 27);
                }
            }
            // NR5G service status info (0x4E)
            0x4E if v.len() >= 2 => {
                info.nr5g_srv_status = Some(v[0]);
                info.nr5g_true_srv_status = Some(v[1]);
            }
            // NR5G sys info / TAC (0x4F, 0x5E)
            0x4F | 0x5E if v.len() >= 4 => {
                info.nr5g_tac = read_u32_le(v, 0);
            }
            // VoPS support (0x5B, 0x67, 0x68)
            0x5B | 0x67 | 0x68 if !v.is_empty() => {
                info.vops_supported = Some(v[0] != 0);
            }
            // ENDC availability (0x5C, 0x62, 0x63)
            0x5C | 0x62 | 0x63 if !v.is_empty() => {
                info.endc_available = Some(v[0] != 0);
            }
            // DCNR restriction (0x5D, 0x64, 0x65)
            0x5D | 0x64 | 0x65 if !v.is_empty() => {
                info.dcnr_restricted = Some(v[0] != 0);
            }
            _ => {}
        }
    }

    info
}

/// Single-pass decode of `NAS_GET_CELL_LOCATION_INFO` (`0x0043`).
pub fn decode_nas_cell_location_info(payload: &[u8]) -> NasCellLocationInfo {
    let mut info = NasCellLocationInfo::default();
    if !result_ok_or_absent(payload) {
        return info;
    }

    for (tag, v) in TlvIter::new(payload) {
        match tag {
            // LTE intra-freq cell info: ue_in_idle(1), plmn(3), tac(2), global_cell_id(4), earfcn(2/4), pci(2)
            0x13 if v.len() >= 14 => {
                info.lte_tac = read_u16_le(v, 4);
                info.lte_earfcn = read_u16_le(v, 10).map(|e| e as u32);
                info.lte_pci = read_u16_le(v, 12);
            }
            // NR5G cell info (0x28 / 0x29): pci(u16) + arfcn(u32)
            0x28 | 0x29 if v.len() >= 6 => {
                info.nr5g_pci = read_u16_le(v, 0);
                info.nr5g_arfcn = read_u32_le(v, 2);
            }
            _ => {}
        }
    }

    info
}

// ---------------------------------------------------------------------------
// UIM (User Identity Module Service — 0x0B)
// ---------------------------------------------------------------------------

/// Decoded application entry inside `UIM_GET_CARD_STATUS` (`TLV 0x10`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UimAppStatus {
    pub app_type: u8,
    pub app_state: u8,
    pub perso_state: u8,
    pub perso_feature: u8,
    pub perso_retries: u8,
    pub perso_unblock_retries: u8,
    pub aid: Vec<u8>,
    pub upin_replaced: u8,
    pub pin1_state: u8,
    pub pin1_retries: u8,
    pub puk1_retries: u8,
    pub pin2_state: u8,
    pub pin2_retries: u8,
    pub puk2_retries: u8,
}

/// Decoded card slot entry inside `UIM_GET_CARD_STATUS` (`TLV 0x10`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UimCardSlot {
    pub card_state: u8,
    pub upin_state: u8,
    pub upin_retries: u8,
    pub upuk_retries: u8,
    pub error_code: u8,
    pub applications: Vec<UimAppStatus>,
}

/// Full decoded `UIM_GET_CARD_STATUS` (`0x002F`) / `UIM_STATUS_CHANGE_IND` (`0x0032`) TLV `0x10`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UimCardStatus {
    pub index_gw_pri: u16,
    pub index_1x_pri: u16,
    pub index_gw_sec: u16,
    pub index_1x_sec: u16,
    pub cards: Vec<UimCardSlot>,
}

/// MEP port entry inside `UIM_GET_SLOTS_STATUS` (`0x0047`) / `UIM_SLOTS_STATUS_IND` (`0x0048`) `TLV 0x14`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UimMepPortStatus {
    pub port_status: u32,
    pub logical_slot: u8,
    pub iccid: Vec<u8>,
}

/// Physical slot entry from `UIM_GET_SLOTS_STATUS` (`0x0047`) / `UIM_SLOTS_STATUS_IND` (`0x0048`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UimPhysicalSlotStatus {
    pub physical_card_status: u32,
    pub physical_slot_status: u32,
    pub logical_slot: u8,
    pub iccid: Vec<u8>,
    /// Optional `TLV 0x11`: card protocol (`0=UNKNOWN, 1=ICC, 2=UICC`).
    pub card_protocol: Option<u32>,
    /// Optional `TLV 0x11`: number of applications on the card.
    pub num_app: Option<u8>,
    /// Optional `TLV 0x11`: Answer-To-Reset bytes.
    pub atr: Vec<u8>,
    /// Optional `TLV 0x11`: whether the physical slot is an eUICC.
    pub is_euicc: bool,
    /// Optional `TLV 0x12`: eUICC EID bytes.
    pub eid: Vec<u8>,
    /// Optional `TLV 0x13`: refined physical card state (`0=UNKNOWN, 1=ABSENT, 2=PRESENT, 3=ERROR, 4=RESTRICTED`).
    pub physical_card_state: Option<u8>,
    /// Optional `TLV 0x13`: physical card error reason.
    pub err_reason: Option<u8>,
    /// Optional `TLV 0x14`: whether Multiple Enabled Profiles (MEP) is supported.
    pub is_mep: bool,
    /// Optional `TLV 0x14`: MEP mode (`u32_le`).
    pub mep_mode: Option<u32>,
    /// Optional `TLV 0x14`: maximum MEP ports.
    pub max_ports: Option<u8>,
    /// Optional `TLV 0x14`: per-port status entries.
    pub ports: Vec<UimMepPortStatus>,
}

/// Encode `UIM_EVENT_REG` (`0x002E`) request with `TLV 0x01` (`event_mask: u32 LE`).
pub fn encode_uim_event_reg(txn: u16, event_mask: u32) -> Vec<u8> {
    let mut b = StackTlvBuilder::<16>::new_request(txn, QMI_UIM_EVENT_REG);
    b.push_u32(0x01, event_mask);
    b.finish_vec()
}

/// Encode `UIM_POWER_DOWN` (`0x0030`) request (`TLV 0x01: u8 = slot_1based`).
pub fn encode_uim_power_down(txn: u16, slot_1based: u8) -> Vec<u8> {
    let mut b = StackTlvBuilder::<16>::new_request(txn, QMI_UIM_POWER_DOWN);
    b.push_u8(0x01, slot_1based);
    b.finish_vec()
}

/// Encode `UIM_POWER_UP` (`0x0031`) request (`TLV 0x01: u8`, opt `TLV 0x10: u8`,
/// opt `TLV 0x11: u32_le`).
pub fn encode_uim_power_up(
    txn: u16,
    slot_1based: u8,
    ignore_hot_swap: Option<bool>,
    card_mode: Option<u32>,
) -> Vec<u8> {
    let mut b = StackTlvBuilder::<32>::new_request(txn, QMI_UIM_POWER_UP);
    b.push_u8(0x01, slot_1based);
    if let Some(ignore) = ignore_hot_swap {
        b.push_u8(0x10, u8::from(ignore));
    }
    if let Some(mode) = card_mode {
        b.push_u32(0x11, mode);
    }
    b.finish_vec()
}

/// Encode `UIM_CHANGE_PROVISIONING_SESSION` (`0x0038`) request:
/// `TLV 0x01: [session_type: u8, activate: u8]`, and optional
/// `TLV 0x10: [slot_1based: u8, aid_len: u8, aid[..]]` only when `activate && slot_1based.is_some()`.
pub fn encode_uim_change_provisioning_session(
    txn: u16,
    session_type: u8,
    activate: bool,
    slot_1based: Option<u8>,
    aid: &[u8],
) -> Vec<u8> {
    let mut b = TlvBuilder::new_request(txn, QMI_UIM_CHANGE_PROVISIONING_SESSION, 12 + aid.len());
    b.push_raw(0x01, &[session_type, u8::from(activate)]);
    if activate {
        if let Some(slot) = slot_1based {
            let take = aid.len().min(u8::MAX as usize);
            let mut app_info = Vec::with_capacity(2 + take);
            app_info.push(slot);
            app_info.push(take as u8);
            app_info.extend_from_slice(&aid[..take]);
            b.push_raw(0x10, &app_info);
        }
    }
    b.finish()
}

/// Encode `UIM_SWITCH_SLOT_EXT` (`0x0062`) request:
/// `TLV 0x01: [len: u8, physical_slots_1based: u32_le...]`,
/// opt `TLV 0x10: [len: u8, port_ids: u8...]`.
pub fn encode_uim_switch_slot_ext(
    txn: u16,
    physical_slots_1based: &[u32],
    port_ids: Option<&[u8]>,
) -> Vec<u8> {
    let n = physical_slots_1based.len().min(u8::MAX as usize);
    let cap = 4 + n * 4 + port_ids.map_or(0, |p| 4 + p.len());
    let mut b = TlvBuilder::new_request(txn, QMI_UIM_SWITCH_SLOT_EXT, cap);
    let mut tlv01 = Vec::with_capacity(1 + n * 4);
    tlv01.push(n as u8);
    for &slot in &physical_slots_1based[..n] {
        tlv01.extend_from_slice(&slot.to_le_bytes());
    }
    b.push_raw(0x01, &tlv01);
    if let Some(ports) = port_ids {
        let pn = ports.len().min(u8::MAX as usize);
        let mut tlv10 = Vec::with_capacity(1 + pn);
        tlv10.push(pn as u8);
        tlv10.extend_from_slice(&ports[..pn]);
        b.push_raw(0x10, &tlv10);
    }
    b.finish()
}

/// Encode `UIM_GET_SLOTS_STATUS` (`0x0047`) request.
pub fn encode_uim_get_slots_status(txn: u16) -> Vec<u8> {
    StackTlvBuilder::<QMI_HDR_LEN>::new_request(txn, QMI_UIM_GET_SLOTS_STATUS).finish_vec()
}

/// Encode `UIM_GET_CARD_STATUS` (`0x002F`) request.
pub fn encode_uim_get_card_status(txn: u16) -> Vec<u8> {
    StackTlvBuilder::<QMI_HDR_LEN>::new_request(txn, QMI_UIM_GET_CARD_STATUS).finish_vec()
}

/// Encode `UIM_STATUS` (`0x0051`) request.
pub fn encode_uim_status(txn: u16) -> Vec<u8> {
    StackTlvBuilder::<QMI_HDR_LEN>::new_request(txn, QMI_UIM_STATUS).finish_vec()
}

fn push_uim_session_and_file(
    b: &mut TlvBuilder,
    session_type: u8,
    aid: &[u8],
    file_id: u16,
    path: &[u16],
) {
    let mut sess = Vec::with_capacity(2 + aid.len());
    sess.push(session_type);
    sess.push(aid.len().min(u8::MAX as usize) as u8);
    sess.extend_from_slice(&aid[..aid.len().min(u8::MAX as usize)]);
    b.push_raw(0x01, &sess);

    let path_bytes_len = (path.len() * 2).min(u8::MAX as usize);
    let mut f_tlv = Vec::with_capacity(3 + path_bytes_len);
    f_tlv.extend_from_slice(&file_id.to_le_bytes());
    f_tlv.push(path_bytes_len as u8);
    for &p in path.iter().take(path_bytes_len / 2) {
        f_tlv.extend_from_slice(&p.to_le_bytes());
    }
    b.push_raw(0x02, &f_tlv);
}

/// Encode `UIM_READ_TRANSPARENT` (`0x0020`) request (e.g., `EF_IMSI = 0x6F07`, path `[0x3F00, 0x7FFF]`).
pub fn encode_uim_read_transparent(
    txn: u16,
    session_type: u8,
    aid: &[u8],
    file_id: u16,
    path: &[u16],
    offset: u16,
    length: u16,
) -> Vec<u8> {
    let mut b = TlvBuilder::new_request(txn, QMI_UIM_READ_TRANSPARENT, 32 + aid.len());
    push_uim_session_and_file(&mut b, session_type, aid, file_id, path);
    let mut rd = [0u8; 4];
    rd[0..2].copy_from_slice(&offset.to_le_bytes());
    rd[2..4].copy_from_slice(&length.to_le_bytes());
    b.push_raw(0x03, &rd);
    b.finish()
}

/// Encode `UIM_READ_RECORD` (`0x0021`) request.
pub fn encode_uim_read_record(
    txn: u16,
    session_type: u8,
    aid: &[u8],
    file_id: u16,
    path: &[u16],
    record: u16,
    length: u16,
) -> Vec<u8> {
    let mut b = TlvBuilder::new_request(txn, QMI_UIM_READ_RECORD, 32 + aid.len());
    push_uim_session_and_file(&mut b, session_type, aid, file_id, path);
    let mut rd = [0u8; 4];
    rd[0..2].copy_from_slice(&record.to_le_bytes());
    rd[2..4].copy_from_slice(&length.to_le_bytes());
    b.push_raw(0x03, &rd);
    b.finish()
}

/// Encode `UIM_UPDATE_BINARY` (`0x0022`) request.
pub fn encode_uim_update_binary(
    txn: u16,
    session_type: u8,
    aid: &[u8],
    file_id: u16,
    path: &[u16],
    offset: u16,
    data: &[u8],
) -> Vec<u8> {
    let mut b = TlvBuilder::new_request(txn, QMI_UIM_UPDATE_BINARY, 32 + aid.len() + data.len());
    push_uim_session_and_file(&mut b, session_type, aid, file_id, path);
    let mut wr = Vec::with_capacity(4 + data.len());
    wr.extend_from_slice(&offset.to_le_bytes());
    wr.extend_from_slice(&(data.len().min(u16::MAX as usize) as u16).to_le_bytes());
    wr.extend_from_slice(data);
    b.push_raw(0x03, &wr);
    b.finish()
}

/// Encode `UIM_UPDATE_RECORD` (`0x0023`) request.
pub fn encode_uim_update_record(
    txn: u16,
    session_type: u8,
    aid: &[u8],
    file_id: u16,
    path: &[u16],
    record: u16,
    data: &[u8],
) -> Vec<u8> {
    let mut b = TlvBuilder::new_request(txn, QMI_UIM_UPDATE_RECORD, 32 + aid.len() + data.len());
    push_uim_session_and_file(&mut b, session_type, aid, file_id, path);
    let mut wr = Vec::with_capacity(4 + data.len());
    wr.extend_from_slice(&record.to_le_bytes());
    wr.extend_from_slice(&(data.len().min(u16::MAX as usize) as u16).to_le_bytes());
    wr.extend_from_slice(data);
    b.push_raw(0x03, &wr);
    b.finish()
}

/// Encode `UIM_GET_FILE_ATTRIBUTES` (`0x0024`) request.
pub fn encode_uim_get_file_attributes(
    txn: u16,
    session_type: u8,
    aid: &[u8],
    file_id: u16,
    path: &[u16],
) -> Vec<u8> {
    let mut b = TlvBuilder::new_request(txn, QMI_UIM_GET_FILE_ATTRIBUTES, 24 + aid.len());
    push_uim_session_and_file(&mut b, session_type, aid, file_id, path);
    b.finish()
}

/// Encode `UIM_VERIFY_PIN` (`0x0026`) request.
pub fn encode_uim_verify_pin(
    txn: u16,
    session_type: u8,
    aid: &[u8],
    pin_id: u8,
    pin_value: &[u8],
) -> Vec<u8> {
    let mut b = TlvBuilder::new_request(txn, QMI_UIM_VERIFY_PIN, 16 + aid.len() + pin_value.len());
    let mut sess = Vec::with_capacity(2 + aid.len());
    sess.push(session_type);
    sess.push(aid.len().min(u8::MAX as usize) as u8);
    sess.extend_from_slice(&aid[..aid.len().min(u8::MAX as usize)]);
    b.push_raw(0x01, &sess);

    let pin_len = pin_value.len().min(u8::MAX as usize);
    let mut info = Vec::with_capacity(2 + pin_len);
    info.push(pin_id);
    info.push(pin_len as u8);
    info.extend_from_slice(&pin_value[..pin_len]);
    b.push_raw(0x02, &info);
    b.finish()
}

/// Decode raw read content (`TLV 0x11`) from `UIM_READ_TRANSPARENT` (`0x0020`)
/// or `UIM_READ_RECORD` (`0x0021`).
pub fn decode_uim_read_result(payload: &[u8]) -> Option<&[u8]> {
    if !result_ok_or_absent(payload) {
        return None;
    }
    let val = find_tlv(payload, 0x11)?;
    let content_len = read_u16_le(val, 0)? as usize;
    val.get(2..2usize.checked_add(content_len)?)
}

/// Decode `EF_IMSI` (`0x6F07`) from a `UIM_READ_TRANSPARENT` response payload
/// using `bcd_decode_imsi`.
pub fn decode_uim_read_transparent_imsi(payload: &[u8]) -> Option<String> {
    let raw = decode_uim_read_result(payload)?;
    bcd_decode_imsi(raw)
}

/// Decode `UIM_GET_SLOTS_STATUS` (`0x0047`) response or `UIM_SLOTS_STATUS_IND` (`0x0048`)
/// indication (`TLV 0x10`..`0x14`).
pub fn decode_uim_slots_status(payload: &[u8]) -> Option<Vec<UimPhysicalSlotStatus>> {
    if !result_ok_or_absent(payload) {
        return None;
    }
    let val = find_tlv(payload, 0x10)?;
    if val.is_empty() {
        return None;
    }
    let num_slots = val[0] as usize;
    let mut off = 1usize;
    let mut slots = Vec::with_capacity(num_slots.min(8));
    for _ in 0..num_slots {
        if off + 10 > val.len() {
            return None;
        }
        let physical_card_status = read_u32_le(val, off)?;
        let physical_slot_status = read_u32_le(val, off + 4)?;
        let logical_slot = val[off + 8];
        let iccid_len = val[off + 9] as usize;
        off += 10;
        let iccid = val.get(off..off.checked_add(iccid_len)?)?.to_vec();
        off += iccid_len;
        slots.push(UimPhysicalSlotStatus {
            physical_card_status,
            physical_slot_status,
            logical_slot,
            iccid,
            ..UimPhysicalSlotStatus::default()
        });
    }

    // Optional TLV 0x11: physical_slot_information (card_protocol, num_app, atr, is_euicc)
    if let Some(v) = find_tlv(payload, 0x11) {
        if !v.is_empty() {
            let count = v[0] as usize;
            let mut o = 1usize;
            for idx in 0..count {
                if o + 6 > v.len() {
                    break;
                }
                let Some(card_protocol) = read_u32_le(v, o) else {
                    break;
                };
                let num_app = v[o + 4];
                let atr_len = v[o + 5] as usize;
                o += 6;
                if o + atr_len + 1 > v.len() {
                    break;
                }
                let atr = v[o..o + atr_len].to_vec();
                let is_euicc = v[o + atr_len] != 0;
                o += atr_len + 1;
                if let Some(slot) = slots.get_mut(idx) {
                    slot.card_protocol = Some(card_protocol);
                    slot.num_app = Some(num_app);
                    slot.atr = atr;
                    slot.is_euicc = is_euicc;
                }
            }
        }
    }

    // Optional TLV 0x12: eid_info (per-slot eid_len + eid[])
    if let Some(v) = find_tlv(payload, 0x12) {
        if !v.is_empty() {
            let count = v[0] as usize;
            let mut o = 1usize;
            for idx in 0..count {
                if o >= v.len() {
                    break;
                }
                let eid_len = v[o] as usize;
                o += 1;
                if o + eid_len > v.len() {
                    break;
                }
                let eid = v[o..o + eid_len].to_vec();
                o += eid_len;
                if let Some(slot) = slots.get_mut(idx) {
                    slot.eid = eid;
                }
            }
        }
    }

    // Optional TLV 0x13: physical_card_state_info (physical_card_state: u8, err_reason: u8)
    if let Some(v) = find_tlv(payload, 0x13) {
        if !v.is_empty() {
            let count = v[0] as usize;
            let mut o = 1usize;
            for idx in 0..count {
                if o + 2 > v.len() {
                    break;
                }
                let physical_card_state = v[o];
                let err_reason = v[o + 1];
                o += 2;
                if let Some(slot) = slots.get_mut(idx) {
                    slot.physical_card_state = Some(physical_card_state);
                    slot.err_reason = Some(err_reason);
                }
            }
        }
    }

    // Optional TLV 0x14: MEP slot status (is_mep: u8, mep_mode: u32_le, max_ports: u8, ports[])
    if let Some(v) = find_tlv(payload, 0x14) {
        if !v.is_empty() {
            let count = v[0] as usize;
            let mut o = 1usize;
            for idx in 0..count {
                if o + 7 > v.len() {
                    break;
                }
                let is_mep = v[o] != 0;
                let Some(mep_mode) = read_u32_le(v, o + 1) else {
                    break;
                };
                let max_ports = v[o + 5];
                let ports_len = v[o + 6] as usize;
                o += 7;
                let mut ports = Vec::with_capacity(ports_len.min(8));
                let mut truncated = false;
                for _ in 0..ports_len {
                    if o + 6 > v.len() {
                        truncated = true;
                        break;
                    }
                    let Some(port_status) = read_u32_le(v, o) else {
                        truncated = true;
                        break;
                    };
                    let logical_slot = v[o + 4];
                    let iccid_len = v[o + 5] as usize;
                    o += 6;
                    if o + iccid_len > v.len() {
                        truncated = true;
                        break;
                    }
                    let iccid = v[o..o + iccid_len].to_vec();
                    o += iccid_len;
                    ports.push(UimMepPortStatus {
                        port_status,
                        logical_slot,
                        iccid,
                    });
                }
                if let Some(slot) = slots.get_mut(idx) {
                    slot.is_mep = is_mep;
                    slot.mep_mode = Some(mep_mode);
                    slot.max_ports = Some(max_ports);
                    slot.ports = ports;
                }
                if truncated {
                    break;
                }
            }
        }
    }

    Some(slots)
}

/// Decode full `UIM_GET_CARD_STATUS` (`0x002F`) / `UIM_STATUS_CHANGE_IND` (`0x0032`)
/// payload (`TLV 0x10` including slots and `applications[]`).
pub fn decode_uim_card_status(payload: &[u8]) -> Option<UimCardStatus> {
    if !result_ok_or_absent(payload) {
        return None;
    }
    let val = find_tlv(payload, 0x10)?;
    if val.len() < 9 {
        return None;
    }
    let index_gw_pri = read_u16_le(val, 0)?;
    let index_1x_pri = read_u16_le(val, 2)?;
    let index_gw_sec = read_u16_le(val, 4)?;
    let index_1x_sec = read_u16_le(val, 6)?;
    let num_cards = val[8] as usize;

    let mut off = 9usize;
    let mut cards = Vec::with_capacity(num_cards.min(4));
    for _ in 0..num_cards {
        if off + 6 > val.len() {
            return None;
        }
        let card_state = val[off];
        let upin_state = val[off + 1];
        let upin_retries = val[off + 2];
        let upuk_retries = val[off + 3];
        let error_code = val[off + 4];
        let num_app = val[off + 5] as usize;
        off += 6;

        let mut applications = Vec::with_capacity(num_app.min(16));
        for _ in 0..num_app {
            if off + 7 > val.len() {
                return None;
            }
            let app_type = val[off];
            let app_state = val[off + 1];
            let perso_state = val[off + 2];
            let perso_feature = val[off + 3];
            let perso_retries = val[off + 4];
            let perso_unblock_retries = val[off + 5];
            let aid_len = val[off + 6] as usize;
            off += 7;
            let aid = val.get(off..off.checked_add(aid_len)?)?.to_vec();
            off += aid_len;
            if off + 7 > val.len() {
                return None;
            }
            let upin_replaced = val[off];
            let pin1_state = val[off + 1];
            let pin1_retries = val[off + 2];
            let puk1_retries = val[off + 3];
            let pin2_state = val[off + 4];
            let pin2_retries = val[off + 5];
            let puk2_retries = val[off + 6];
            off += 7;
            applications.push(UimAppStatus {
                app_type,
                app_state,
                perso_state,
                perso_feature,
                perso_retries,
                perso_unblock_retries,
                aid,
                upin_replaced,
                pin1_state,
                pin1_retries,
                puk1_retries,
                pin2_state,
                pin2_retries,
                puk2_retries,
            });
        }
        cards.push(UimCardSlot {
            card_state,
            upin_state,
            upin_retries,
            upuk_retries,
            error_code,
            applications,
        });
    }

    Some(UimCardStatus {
        index_gw_pri,
        index_1x_pri,
        index_gw_sec,
        index_1x_sec,
        cards,
    })
}

/// Decode the primary SIM slot's `card_state` from a `UIM_GET_CARD_STATUS`
/// response payload (`TLV 0x10`).
///
/// Card states: `0x00` = Absent, `0x01` = Present, `0x02` = Error.
pub fn decode_uim_card_state(payload: &[u8]) -> Option<u8> {
    if !result_ok_or_absent(payload) {
        return None;
    }
    let val = find_tlv(payload, 0x10)?;
    if val.len() < 10 || val[8] == 0 {
        return None;
    }
    Some(val[9])
}

// ---------------------------------------------------------------------------
// WDA (Wireless Data Administrative Service — 0x1A)
// ---------------------------------------------------------------------------

/// Ghidra-verified `WDA_SET_DATA_FORMAT` (`0x0020`) configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WdaDataFormatConfig {
    /// TLV `0x11`: link protocol (`2` = IP).
    pub link_prot: u32,
    /// TLV `0x12`: UL data aggregation protocol (`9` = QMAPv5).
    pub ul_data_aggregation_protocol: u32,
    /// TLV `0x13`: DL data aggregation protocol (`9` = QMAPv5).
    pub dl_data_aggregation_protocol: u32,
    /// TLV `0x15`: DL max datagrams (`63`).
    pub dl_data_aggregation_max_datagrams: u32,
    /// TLV `0x16`: DL max size (`64844`).
    pub dl_data_aggregation_max_size: u32,
    /// TLV `0x17`: endpoint ID `(ep_type, iface_id)` (`(4, 1)` = PCIe ep 1).
    pub ep_type: u32,
    pub iface_id: u32,
    /// TLV `0x19`: DL minimum padding (`0`).
    pub dl_minimum_padding: u32,
    /// TLV `0x1B`: UL max datagrams (`32`).
    pub ul_data_aggregation_max_datagrams: u32,
    /// TLV `0x1C`: UL max size (`16384`).
    pub ul_data_aggregation_max_size: u32,
}

impl Default for WdaDataFormatConfig {
    fn default() -> Self {
        Self {
            link_prot: 2,
            ul_data_aggregation_protocol: 9,
            dl_data_aggregation_protocol: 9,
            dl_data_aggregation_max_datagrams: 63,
            dl_data_aggregation_max_size: 64844,
            ep_type: 4,
            iface_id: 1,
            dl_minimum_padding: 0,
            ul_data_aggregation_max_datagrams: 32,
            ul_data_aggregation_max_size: 16384,
        }
    }
}

/// Encode `WDA_SET_DATA_FORMAT` (`0x0020`) using Ghidra-verified SM8735 defaults.
pub fn encode_wda_set_data_format_default(txn: u16) -> Vec<u8> {
    encode_wda_set_data_format(txn, &WdaDataFormatConfig::default())
}

/// Encode `WDA_SET_DATA_FORMAT` (`0x0020`) with explicit configuration.
pub fn encode_wda_set_data_format(txn: u16, cfg: &WdaDataFormatConfig) -> Vec<u8> {
    let mut ep = [0u8; 8];
    ep[0..4].copy_from_slice(&cfg.ep_type.to_le_bytes());
    ep[4..8].copy_from_slice(&cfg.iface_id.to_le_bytes());

    let mut b = StackTlvBuilder::<128>::new_request(txn, QMI_WDA_SET_DATA_FORMAT);
    b.push_u32(0x11, cfg.link_prot);
    b.push_u32(0x12, cfg.ul_data_aggregation_protocol);
    b.push_u32(0x13, cfg.dl_data_aggregation_protocol);
    b.push_u32(0x15, cfg.dl_data_aggregation_max_datagrams);
    b.push_u32(0x16, cfg.dl_data_aggregation_max_size);
    b.push_raw(0x17, &ep);
    b.push_u32(0x19, cfg.dl_minimum_padding);
    b.push_u8(0x1A, 1); // flow_control = enabled
    b.push_u32(0x1B, cfg.ul_data_aggregation_max_datagrams);
    b.push_u32(0x1C, cfg.ul_data_aggregation_max_size);
    b.push_raw(0x1D, &[1u8, 1u8]); // coalescing_info (TCP + UDP coalescing)
    b.finish_vec()
}

/// Decoded negotiated parameters from `WDA_SET_DATA_FORMAT` (`0x0020`) response.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct WdaNegotiatedFormat {
    /// TLV `0x11`: negotiated link protocol (`2` = IP).
    pub link_protocol: Option<u32>,
    /// TLV `0x12`: negotiated UL data aggregation protocol.
    pub ul_agg_proto: Option<u32>,
    /// TLV `0x13`: negotiated DL data aggregation protocol.
    pub dl_agg_proto: Option<u32>,
    /// TLV `0x15`: negotiated DL max datagrams.
    pub dl_max_datagrams: Option<u32>,
    /// TLV `0x16`: negotiated DL max size.
    pub dl_max_size: Option<u32>,
    /// TLV `0x1B`: negotiated UL max datagrams.
    pub ul_max_datagrams: Option<u32>,
    /// TLV `0x1C`: negotiated UL max size.
    pub ul_max_size: Option<u32>,
    /// TLV `0x1A`: negotiated flow control (`u8`).
    pub flow_control: Option<u8>,
    /// TLV `0x1D`: coalescing enabled/valid (`true` when TLV `0x1D` present and non-zero).
    pub coalescing_valid: bool,
}

/// Encode `WDA_SET_CAPABILITY` (`0x0030`) request for the default IPA endpoint.
///
/// Verified against SM8735 `libqmiservices.so` WDA IDL (`msg 0x0030`, `tidx=34`):
/// - TLV `0x01`: `{ep_type: u32 LE, iface_id: u32 LE}`
/// - TLV `0x10`: `flow_control: u32 LE` (`QMI_IDL_GENERIC_4_BYTE`)
/// - TLV `0x12`: `ssc_m3: u8`
pub fn encode_wda_set_capability(
    txn: u16,
    ep_type: u32,
    iface_id: u32,
    flow_control: bool,
    ssc_m3: bool,
) -> Vec<u8> {
    let mut ep = [0u8; 8];
    ep[0..4].copy_from_slice(&ep_type.to_le_bytes());
    ep[4..8].copy_from_slice(&iface_id.to_le_bytes());

    let mut b = StackTlvBuilder::<32>::new_request(txn, QMI_WDA_SET_CAPABILITY);
    b.push_raw(0x01, &ep);
    b.push_u32(0x10, u32::from(flow_control));
    b.push_u8(0x12, u8::from(ssc_m3));
    b.finish_vec()
}

/// Encode `WDA_SET_CAPABILITY` (`0x0030`) request for the Low-Latency (LL) IPA endpoint.
///
/// Verified against SM8735 `libnicm_internal.so` + `libqmiservices.so` WDA IDL:
/// - TLV `0x01`: `{ep_type: u32 LE, iface_id: u32 LE}`
/// - TLV `0x11`: `low_latency_capability: u8` (omits TLV `0x10` / `0x12`)
pub fn encode_wda_set_capability_ll(
    txn: u16,
    ep_type: u32,
    iface_id: u32,
    low_latency: bool,
) -> Vec<u8> {
    let mut ep = [0u8; 8];
    ep[0..4].copy_from_slice(&ep_type.to_le_bytes());
    ep[4..8].copy_from_slice(&iface_id.to_le_bytes());

    let mut b = StackTlvBuilder::<32>::new_request(txn, QMI_WDA_SET_CAPABILITY);
    b.push_raw(0x01, &ep);
    b.push_u8(0x11, u8::from(low_latency));
    b.finish_vec()
}

/// Encode SM8735 binary-verified `WDA_SET_DATA_FORMAT` (`0x0020`) request.
///
/// Emits TLVs `0x11=2`, `0x12`, `0x13`, `0x15`, `0x16`, `0x17`, `0x1A=1`, `0x1B`,
/// `0x1C`, and optional `0x1D=[1, 1]` when `coalescing == true`. Omits `0x19`.
#[allow(clippy::too_many_arguments)]
pub fn encode_wda_set_data_format_full(
    txn: u16,
    ep_type: u32,
    iface_id: u32,
    ul_agg_proto: u32,
    dl_agg_proto: u32,
    dl_max_pkts: u32,
    dl_max_size: u32,
    ul_max_pkts: u32,
    ul_max_size: u32,
    coalescing: bool,
) -> Vec<u8> {
    let mut ep = [0u8; 8];
    ep[0..4].copy_from_slice(&ep_type.to_le_bytes());
    ep[4..8].copy_from_slice(&iface_id.to_le_bytes());

    let mut b = StackTlvBuilder::<128>::new_request(txn, QMI_WDA_SET_DATA_FORMAT);
    b.push_u32(0x11, 2); // link_protocol = IP
    b.push_u32(0x12, ul_agg_proto);
    b.push_u32(0x13, dl_agg_proto);
    b.push_u32(0x15, dl_max_pkts);
    b.push_u32(0x16, dl_max_size);
    b.push_raw(0x17, &ep);
    b.push_u8(0x1A, 1); // flow_control = enabled
    b.push_u32(0x1B, ul_max_pkts);
    b.push_u32(0x1C, ul_max_size);
    if coalescing {
        b.push_raw(0x1D, &[1u8, 1u8]);
    }
    b.finish_vec()
}

/// Decode `WDA_SET_DATA_FORMAT` (`0x0020`) response TLVs into negotiated parameters.
pub fn decode_wda_set_data_format_resp(payload: &[u8]) -> Option<WdaNegotiatedFormat> {
    if !result_ok_or_absent(payload) {
        return None;
    }
    let mut out = WdaNegotiatedFormat::default();
    for (tag, v) in TlvIter::new(payload) {
        match tag {
            0x11 => out.link_protocol = read_u32_le(v, 0),
            0x12 => out.ul_agg_proto = read_u32_le(v, 0),
            0x13 => out.dl_agg_proto = read_u32_le(v, 0),
            0x15 => out.dl_max_datagrams = read_u32_le(v, 0),
            0x16 => out.dl_max_size = read_u32_le(v, 0),
            0x1A => out.flow_control = v.first().copied(),
            0x1B => out.ul_max_datagrams = read_u32_le(v, 0),
            0x1C => out.ul_max_size = read_u32_le(v, 0),
            0x1D => out.coalescing_valid = v.iter().any(|&b| b != 0),
            _ => {}
        }
    }
    Some(out)
}

/// Encode `WDA_SET_QMAP_SETTINGS` (`0x002B`) request.
///
/// - TLV `0x11`: `{ep_type: u32 LE, iface_id: u32 LE}`
/// - TLV `0x12`: `in_band_fc: u8`
pub fn encode_wda_set_qmap_settings(
    txn: u16,
    ep_type: u32,
    iface_id: u32,
    in_band_fc: bool,
) -> Vec<u8> {
    let mut ep = [0u8; 8];
    ep[0..4].copy_from_slice(&ep_type.to_le_bytes());
    ep[4..8].copy_from_slice(&iface_id.to_le_bytes());

    let mut b = StackTlvBuilder::<32>::new_request(txn, QMI_WDA_SET_QMAP_SETTINGS);
    b.push_raw(0x11, &ep);
    b.push_u8(0x12, u8::from(in_band_fc));
    b.finish_vec()
}

// ---------------------------------------------------------------------------
// DSD (Data System Determination Service — 0x2A)
// ---------------------------------------------------------------------------

/// Encode `DSD_BIND_SUBSCRIPTION` (`0x0027`) request.
///
/// TLV `0x01`: `u32 LE = (slot as u32) + 1` (`1 = PRIMARY`, `2 = SECONDARY`).
pub fn encode_dsd_bind_subscription(txn: u16, slot: u8) -> Vec<u8> {
    let mut b = StackTlvBuilder::<16>::new_request(txn, QMI_DSD_BIND_SUBSCRIPTION);
    b.push_u32(0x01, (slot as u32) + 1);
    b.finish_vec()
}

/// Encode `DSD_INDICATION_REGISTER` (`0x0038`) request (`TLV 0x18 = 1u8`: `report_current_dds`).
pub fn encode_dsd_indication_register(txn: u16) -> Vec<u8> {
    let mut b = StackTlvBuilder::<16>::new_request(txn, QMI_DSD_INDICATION_REGISTER);
    b.push_u8(0x18, 1);
    b.finish_vec()
}

/// Encode `DSD_SWITCH_DDS` (`0x004E`) request.
///
/// - TLV `0x01`: `u32 LE = (target_slot as u32) + 1`
/// - TLV `0x10`: `u32 LE = if permanent { 0 } else { 1 }` (`0 = PERMANENT`, `1 = TEMPORARY`)
pub fn encode_dsd_switch_dds(txn: u16, target_slot: u8, permanent: bool) -> Vec<u8> {
    let mut b = StackTlvBuilder::<24>::new_request(txn, QMI_DSD_SWITCH_DDS);
    b.push_u32(0x01, (target_slot as u32) + 1);
    b.push_u32(0x10, if permanent { 0 } else { 1 });
    b.finish_vec()
}

/// Encode `DSD_GET_CURRENT_DDS` (`0x004F`) request (empty payload).
pub fn encode_dsd_get_current_dds(txn: u16) -> Vec<u8> {
    StackTlvBuilder::<QMI_HDR_LEN>::new_request(txn, QMI_DSD_GET_CURRENT_DDS).finish_vec()
}

/// Decode `DSD_GET_CURRENT_DDS` (`0x004F`) response (TLV `0x10` or `0x01`, `u32 LE`).
///
/// Maps QMI 1-based subscription ID to 0-based slot index: `1 -> Some(0)`, `2 -> Some(1)`.
pub fn decode_dsd_current_dds_resp(payload: &[u8]) -> Option<u8> {
    if !result_ok_or_absent(payload) {
        return None;
    }
    let val = find_tlv(payload, 0x10).or_else(|| find_tlv(payload, 0x01))?;
    match read_u32_le(val, 0)? {
        1 => Some(0),
        2 => Some(1),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// WDS (Wireless Data Service — 0x01)
// ---------------------------------------------------------------------------

/// Decoded runtime network settings from `WDS_GET_RUNTIME_SETTINGS` (`0x002D`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WdsRuntimeSettings {
    /// TLV `0x1E`: IPv4 address (u32 LE).
    pub ipv4_addr: Option<u32>,
    /// TLV `0x20`: IPv4 gateway (u32 LE).
    pub ipv4_gateway: Option<u32>,
    /// TLV `0x21`: IPv4 subnet mask (u32 LE).
    pub ipv4_subnet_mask: Option<u32>,
    /// TLV `0x15`: Primary IPv4 DNS (u32 LE).
    pub dns_v4_primary: Option<u32>,
    /// TLV `0x16`: Secondary IPv4 DNS (u32 LE).
    pub dns_v4_secondary: Option<u32>,
    /// TLV `0x27`: Primary IPv6 DNS (16 bytes).
    pub dns_v6_primary: Option<[u8; 16]>,
    /// TLV `0x28`: Secondary IPv6 DNS (16 bytes).
    pub dns_v6_secondary: Option<[u8; 16]>,
    /// TLV `0x25`: IPv6 address + prefix length.
    pub ipv6_addr: Option<([u8; 16], u8)>,
    /// TLV `0x26`: IPv6 gateway + prefix length.
    pub ipv6_gateway: Option<([u8; 16], u8)>,
    /// TLV `0x29`: MTU (u32 LE).
    pub mtu: Option<u32>,
    /// TLV `0x23`: P-CSCF IPv4 addresses.
    pub pcscf_v4: Vec<u32>,
    /// TLV `0x22`: P-CSCF IPv6 addresses.
    pub pcscf_v6: Vec<[u8; 16]>,
}

/// Encode `WDS_BIND_MUX_DATA_PORT` (`0x00A2`) request.
///
/// Encodes TLV `0x10` (`ep_type: u32 LE`, `iface_id: u32 LE`) and
/// TLV `0x11` (`mux_id: u8`).
pub fn encode_wds_bind_mux_port(txn: u16, ep_type: u32, iface_id: u32, mux_id: u8) -> Vec<u8> {
    let mut ep = [0u8; 8];
    ep[0..4].copy_from_slice(&ep_type.to_le_bytes());
    ep[4..8].copy_from_slice(&iface_id.to_le_bytes());

    let mut b = StackTlvBuilder::<32>::new_request(txn, QMI_WDS_BIND_MUX_DATA_PORT);
    b.push_raw(0x10, &ep);
    b.push_u8(0x11, mux_id);
    b.finish_vec()
}

/// Encode `WDS_BIND_SUBSCRIPTION` (`0x00AF`) request.
pub fn encode_wds_bind_subscription(txn: u16, subs_id: u32) -> Vec<u8> {
    let mut b = StackTlvBuilder::<16>::new_request(txn, QMI_WDS_BIND_SUBSCRIPTION);
    b.push_u32(0x01, subs_id);
    b.finish_vec()
}

/// Encode `WDS_SET_CLIENT_IP_FAMILY_PREF` (`0x004D`) request.
pub fn encode_wds_set_ip_family(txn: u16, ipv6: bool) -> Vec<u8> {
    let family = if ipv6 {
        WDS_IP_FAMILY_V6
    } else {
        WDS_IP_FAMILY_V4
    };
    let mut b = StackTlvBuilder::<16>::new_request(txn, QMI_WDS_SET_CLIENT_IP_FAMILY);
    b.push_u8(0x01, family);
    b.finish_vec()
}

/// Encode `WDS_START_NETWORK_INTERFACE` (`0x0020`) request.
///
/// Includes TLV `0x14` (APN string, when non-empty) and TLV `0x19` (`ip_family`).
pub fn encode_wds_start_network_iface(txn: u16, apn: &str, ip_family: u8) -> Vec<u8> {
    encode_wds_start_network_iface_full(txn, apn, None, "", "", ip_family, None)
}

/// Encode `WDS_START_NETWORK_INTERFACE` (`0x0020`) request with full auth & profile TLVs:
/// `0x14` APN, `0x16` auth_pref, `0x17` username, `0x18` password, `0x19` ip_family,
/// and `0x31` profile_index.
///
/// When `auth_pref` is `None` or `Some(0)`, omits `TLV 0x16`, `TLV 0x17`, and `TLV 0x18`
/// so credentials are never sent without an active authentication preference.
pub fn encode_wds_start_network_iface_full(
    txn: u16,
    apn: &str,
    auth_pref: Option<u8>,
    username: &str,
    password: &str,
    ip_family: u8,
    profile_index: Option<u8>,
) -> Vec<u8> {
    let cap = 16 + apn.len() + username.len() + password.len();
    let mut b = TlvBuilder::new_request(txn, QMI_WDS_START_NETWORK_INTERFACE, cap);
    if !apn.is_empty() {
        b.push_str(0x14, apn);
    }
    if let Some(auth) = auth_pref.filter(|&a| a > 0) {
        b.push_u8(0x16, auth);
        if !username.is_empty() {
            b.push_str(0x17, username);
        }
        if !password.is_empty() {
            b.push_str(0x18, password);
        }
    }
    b.push_u8(0x19, ip_family);
    if let Some(prof) = profile_index {
        b.push_u8(0x31, prof);
    }
    b.finish()
}

/// Encode `WDS_CREATE_PROFILE_SETTINGS` (`0x0027`) request for a 3GPP profile (`profile_type = 0`).
///
/// TLVs: `0x01` profile_type (`0 = 3GPP`), `0x11` pdp_type (`0=IPv4, 2=IPv6, 3=IPv4v6`),
/// `0x14` APN name, `0x1B` username, `0x1C` password, `0x1D` auth_pref.
pub fn encode_wds_create_profile_settings(
    txn: u16,
    apn: &str,
    pdp_type: u8,
    auth_pref: Option<u8>,
    username: &str,
    password: &str,
) -> Vec<u8> {
    let cap = 24 + apn.len() + username.len() + password.len();
    let mut b = TlvBuilder::new_request(txn, QMI_WDS_CREATE_PROFILE_SETTINGS, cap);
    b.push_u8(0x01, 0); // 3GPP profile
    b.push_u8(0x11, pdp_type);
    if !apn.is_empty() {
        b.push_str(0x14, apn);
    }
    if let Some(auth) = auth_pref.filter(|&a| a > 0) {
        b.push_u8(0x1D, auth);
        if !username.is_empty() {
            b.push_str(0x1B, username);
        }
        if !password.is_empty() {
            b.push_str(0x1C, password);
        }
    }
    b.finish()
}

/// Encode `WDS_MODIFY_PROFILE_SETTINGS` (`0x0028`) request for an existing 3GPP profile.
///
/// TLVs: `0x01` `(profile_type = 0, profile_index)`, `0x11` pdp_type,
/// `0x14` APN name, `0x1B` username, `0x1C` password, `0x1D` auth_pref.
///
/// Empty string TLVs are sent explicitly so stale modem NV fields are cleared rather
/// than preserved, and credentials are cleared when `auth_pref` is `None` or `Some(0)`.
pub fn encode_wds_modify_profile_settings(
    txn: u16,
    profile_index: u8,
    apn: &str,
    pdp_type: u8,
    auth_pref: Option<u8>,
    username: &str,
    password: &str,
) -> Vec<u8> {
    let eff_auth = auth_pref.unwrap_or(0);
    let cap = 32 + apn.len() + username.len() + password.len();
    let mut b = TlvBuilder::new_request(txn, QMI_WDS_MODIFY_PROFILE_SETTINGS, cap);
    b.push_raw(0x01, &[0u8, profile_index]); // (3GPP, profile_index)
    b.push_u8(0x11, pdp_type);
    b.push_str(0x14, apn);
    b.push_u8(0x1D, eff_auth);
    if eff_auth > 0 {
        b.push_str(0x1B, username);
        b.push_str(0x1C, password);
    } else {
        b.push_str(0x1B, "");
        b.push_str(0x1C, "");
    }
    b.finish()
}

/// Decoded profile identifier from `WDS_CREATE_PROFILE_SETTINGS` (`0x0027`) response (`TLV 0x01`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct WdsProfileId {
    pub profile_type: u8,
    pub profile_index: u8,
}

/// Decoded `WDS_PKT_SRVC_STATUS_IND` (`0x0022`) indication.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct WdsPktSrvcStatusInd {
    /// TLV `0x01` byte 0: connection status (`1=DISCONNECTED, 2=CONNECTED, 3=SUSPENDED, 4=AUTHENTICATING`).
    pub status: u8,
    /// TLV `0x01` byte 1: reconfiguration required flag (`0` or `1`).
    pub reconfig_required: u8,
    /// Optional TLV `0x10`: call end reason (`u16` LE).
    pub call_end_reason: Option<u16>,
    /// Optional TLV `0x11`: verbose call end reason `(verbose_type, verbose_reason)`.
    pub verbose_call_end_reason: Option<(u16, u16)>,
    /// Optional TLV `0x12`: IP family (`4` = IPv4, `6` = IPv6).
    pub ip_family: Option<u8>,
}

/// Decoded `WDS_EXTENDED_IP_CONFIG_IND` (`0x008C`) indication.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct WdsExtendedIpConfigInd {
    /// Optional TLV `0x10`: changed IP config bitmask (`u32` LE).
    pub changed_ip_config: Option<u32>,
    /// Optional TLV `0x11`: extended changed IP config bitmask (`u32` LE).
    pub extended_mask: Option<u32>,
}

/// Encode `WDS_INDICATION_REGISTER` (`0x0003`) for a data-call WDS client:
/// - TLV `0x12 = 1u8` (`report_extended_ip_config_change`)
/// - TLV `0x15 = 1u8` (`report_handoff_information`)
/// - TLV `0x38 = 1u8`
pub fn encode_wds_indication_register_call(txn: u16) -> Vec<u8> {
    let mut b = StackTlvBuilder::<24>::new_request(txn, QMI_WDS_INDICATION_REGISTER);
    b.push_u8(0x12, 1);
    b.push_u8(0x15, 1);
    b.push_u8(0x38, 1);
    b.finish_vec()
}

/// Encode `WDS_INDICATION_REGISTER` (`0x0003`) for a control WDS client:
/// - TLV `0x26 = 1u8`, `0x27 = 1u8`, `0x37 = 1u8`, `0x43 = reg_reject as u8`
pub fn encode_wds_indication_register_ctrl(txn: u16, reg_reject: bool) -> Vec<u8> {
    let mut b = StackTlvBuilder::<32>::new_request(txn, QMI_WDS_INDICATION_REGISTER);
    b.push_u8(0x26, 1);
    b.push_u8(0x27, 1);
    b.push_u8(0x37, 1);
    b.push_u8(0x43, u8::from(reg_reject));
    b.finish_vec()
}

/// Encode `WDS_SET_EVENT_REPORT` (`0x0001`) request with dormancy reporting
/// (`TLV 0x13: u8` = `report_dormancy_status`, verified against SM8735 `libqmiservices.so`
/// `wds_qmi_idl_service_object_v01` & `libqcrilDataModule.so` `updateLinkStateChangeReport`).
pub fn encode_wds_set_event_report(txn: u16, report_dormancy: bool) -> Vec<u8> {
    let mut b = StackTlvBuilder::<16>::new_request(txn, QMI_WDS_SET_EVENT_REPORT);
    b.push_u8(0x13, u8::from(report_dormancy));
    b.finish_vec()
}

/// Decode dormancy status from `WDS_EVENT_REPORT_IND` (`0x0001`):
/// - Primary bearer `TLV 0x18` (1-byte enum: `1 = DORMANT`, `2 = ACTIVE`)
/// - Secondary bearer fallback `TLV 0x2E` (1-byte enum: `1 = DORMANT`, `2 = ACTIVE`)
///
/// Verified against SM8735 `libqmiservices.so` (`enc@0x5b7b`) & `WdsUnsolicitedIndHdlr`.
pub fn decode_wds_event_report_dormancy(payload: &[u8]) -> Option<u8> {
    find_tlv(payload, 0x18)
        .and_then(|v| v.first().copied())
        .or_else(|| find_tlv(payload, 0x2E).and_then(|v| v.first().copied()))
        .filter(|&v| v == 1 || v == 2)
}

/// Encode `WDS_GET_DORMANCY_STATUS` (`0x0030`) request (empty payload for primary bearer).
pub fn encode_wds_get_dormancy_status(txn: u16) -> Vec<u8> {
    StackTlvBuilder::<QMI_HDR_LEN>::new_request(txn, QMI_WDS_GET_DORMANCY_STATUS).finish_vec()
}

/// Decode `WDS_GET_DORMANCY_STATUS` (`0x0030`) response (`TLV 0x01`: `1 = DORMANT`, `2 = ACTIVE`).
pub fn decode_wds_get_dormancy_status(payload: &[u8]) -> Option<u8> {
    if !result_ok_or_absent(payload) {
        return None;
    }
    find_tlv(payload, 0x01)
        .and_then(|v| v.first().copied())
        .filter(|&v| v == 1 || v == 2)
}

/// Decoded `QMI_WDS_GET_CURRENT_CHANNEL_RATE (0x0023)` throughput snapshot in bps.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct WdsChannelRate {
    pub current_tx_bps: u64,
    pub current_rx_bps: u64,
    pub max_tx_bps: u64,
    pub max_rx_bps: u64,
}

impl WdsChannelRate {
    /// Downlink sustainable link capacity estimate in kbps (`LinkCapacityEstimate.aidl`).
    /// Prefers modem `max_rx_bps` (bearer sustainable/AMBR capacity), using
    /// `max(max_rx_bps, current_rx_bps)` so idle instantaneous throughput never
    /// misreports a 100+ Mbps LTE/5G bearer as 5 kbps dial-up.
    pub fn dl_kbps(&self) -> i32 {
        let bps = self.max_rx_bps.max(self.current_rx_bps);
        (bps / 1_000).min(i32::MAX as u64) as i32
    }

    /// Uplink sustainable link capacity estimate in kbps (`LinkCapacityEstimate.aidl`).
    /// Prefers modem `max_tx_bps`, using `max(max_tx_bps, current_tx_bps)`.
    pub fn ul_kbps(&self) -> i32 {
        let bps = self.max_tx_bps.max(self.current_tx_bps);
        (bps / 1_000).min(i32::MAX as u64) as i32
    }
}

/// Encode `QMI_WDS_GET_CURRENT_CHANNEL_RATE (0x0023)` request (empty payload).
pub fn encode_wds_get_current_channel_rate(txn: u16) -> Vec<u8> {
    StackTlvBuilder::<QMI_HDR_LEN>::new_request(txn, QMI_WDS_GET_CURRENT_CHANNEL_RATE).finish_vec()
}

/// Decode `QMI_WDS_GET_CURRENT_CHANNEL_RATE (0x0023)` response (`libdsi_netctrl.so @ 0x2fc58`):
/// - Prefers `TLV 0x10` (`36B`, 64-bit `current_channel_rate_ex` for >4.29 Gbps 5G links)
/// - Falls back to mandatory `TLV 0x01` (`16B`, 32-bit `current_tx, current_rx, max_tx, max_rx` bps).
pub fn decode_wds_current_channel_rate(payload: &[u8]) -> Option<WdsChannelRate> {
    if !result_ok_or_absent(payload) {
        return None;
    }
    let clean32 = |x: u32| if x == u32::MAX { 0u64 } else { u64::from(x) };
    let clean64 = |x: u64| if x == u64::MAX || x > 100_000_000_000 { 0u64 } else { x };

    let mut out = WdsChannelRate::default();
    let mut found = false;

    if let Some(v) = find_tlv(payload, 0x01) {
        if v.len() >= 16 {
            out.current_tx_bps = clean32(read_u32_le(v, 0)?);
            out.current_rx_bps = clean32(read_u32_le(v, 4)?);
            out.max_tx_bps = clean32(read_u32_le(v, 8)?);
            out.max_rx_bps = clean32(read_u32_le(v, 12)?);
            found = true;
        }
    }
    if let Some(v) = find_tlv(payload, 0x10) {
        if v.len() >= 36 {
            let cur_tx = clean64(u64::from_le_bytes(v[4..12].try_into().ok()?));
            let cur_rx = clean64(u64::from_le_bytes(v[12..20].try_into().ok()?));
            let max_tx = clean64(u64::from_le_bytes(v[20..28].try_into().ok()?));
            let max_rx = clean64(u64::from_le_bytes(v[28..36].try_into().ok()?));
            out.current_tx_bps = out.current_tx_bps.max(cur_tx);
            out.current_rx_bps = out.current_rx_bps.max(cur_rx);
            out.max_tx_bps = out.max_tx_bps.max(max_tx);
            out.max_rx_bps = out.max_rx_bps.max(max_rx);
            found = true;
        }
    }
    found.then_some(out)
}

/// Single available data system entry from `QMI_DSD` `TLV 0x10` (`16B`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DsdAvailSys {
    pub technology: u32,
    pub rat_value: u32,
    pub so_mask: u64,
}

/// Decoded `QMI_DSD_GET_SYSTEM_STATUS (0x0024)` / `QMI_DSD_SYSTEM_STATUS_IND (0x0026)`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DsdSystemStatus {
    pub avail_sys: Vec<DsdAvailSys>,
    pub null_bearer_reason: Option<u64>,
}

impl DsdSystemStatus {
    /// True if any available 3GPP LTE entry advertises DL or UL Carrier Aggregation (`0x3_0000`).
    pub fn has_lte_ca(&self) -> bool {
        self.avail_sys.iter().any(|s| {
            s.technology == DSD_TECH_3GPP
                && s.rat_value == DSD_RAT_LTE
                && (s.so_mask & (DSD_SO_MASK_LTE_CA_DL | DSD_SO_MASK_LTE_CA_UL)) != 0
        })
    }

    /// True if any available 3GPP 5G entry advertises 5G NSA (`1 << 43`).
    pub fn has_nr_nsa(&self) -> bool {
        self.avail_sys.iter().any(|s| {
            s.technology == DSD_TECH_3GPP
                && s.rat_value == DSD_RAT_5G
                && (s.so_mask & DSD_SO_MASK_5G_NSA) != 0
        })
    }

    /// True if any available 3GPP 5G entry advertises 5G SA (`1 << 44`).
    pub fn has_nr_sa(&self) -> bool {
        self.avail_sys.iter().any(|s| {
            s.technology == DSD_TECH_3GPP
                && s.rat_value == DSD_RAT_5G
                && (s.so_mask & DSD_SO_MASK_5G_SA) != 0
        })
    }

    /// True if any available 3GPP 5G entry advertises mmWave (`1 << 42`).
    pub fn has_nr_mmwave(&self) -> bool {
        self.avail_sys.iter().any(|s| {
            s.technology == DSD_TECH_3GPP
                && s.rat_value == DSD_RAT_5G
                && (s.so_mask & DSD_SO_MASK_5G_MMWAVE) != 0
        })
    }
}

/// Encode `QMI_DSD_GET_SYSTEM_STATUS (0x0024)` request (empty payload).
pub fn encode_dsd_get_system_status(txn: u16) -> Vec<u8> {
    StackTlvBuilder::<QMI_HDR_LEN>::new_request(txn, QMI_DSD_GET_SYSTEM_STATUS).finish_vec()
}

/// Encode `QMI_DSD_SYSTEM_STATUS_CHANGE (0x0025)` registration request, binary-verified
/// against SM8735 `libqcrilDataModule.so` `DSDModemEndPoint::reportSystemStatusChange @ 0x116bc8`:
/// - `TLV 0x10` (`u8`): `1` = full SO-mask reporting (screen ON), `0` = limited (screen OFF)
/// - `TLV 0x13` (`u8`): `report_null_bearer_reason` (`0`/`1`)
pub fn encode_dsd_system_status_change(
    txn: u16,
    full_so_mask: bool,
    report_null_bearer: bool,
) -> Vec<u8> {
    let mut b = StackTlvBuilder::<24>::new_request(txn, QMI_DSD_SYSTEM_STATUS_CHANGE);
    b.push_u8(0x10, u8::from(full_so_mask));
    b.push_u8(0x13, u8::from(report_null_bearer));
    b.finish_vec()
}

/// Decode `QMI_DSD_GET_SYSTEM_STATUS (0x0024)` response or `QMI_DSD_SYSTEM_STATUS_IND (0x0026)`
/// (`TLV 0x10`: `u8 count` + `count * 16B` `{technology: u32, rat_value: u32, so_mask: u64}`;
/// `TLV 0x14`: `null_bearer_reason: u64`).
pub fn decode_dsd_system_status(payload: &[u8]) -> Option<DsdSystemStatus> {
    if !result_ok_or_absent(payload) {
        return None;
    }
    let mut out = DsdSystemStatus::default();
    let mut saw_any = false;
    if let Some(v) = find_tlv(payload, 0x10) {
        saw_any = true;
        if !v.is_empty() {
            let count = (v[0] as usize).min((v.len() - 1) / 16).min(15);
            out.avail_sys.reserve(count);
            for i in 0..count {
                let b = 1 + i * 16;
                let technology = read_u32_le(v, b)?;
                let rat_value = read_u32_le(v, b + 4)?;
                let so_mask = u64::from_le_bytes(v[b + 8..b + 16].try_into().ok()?);
                out.avail_sys.push(DsdAvailSys {
                    technology,
                    rat_value,
                    so_mask,
                });
            }
        }
    }
    if let Some(v) = find_tlv(payload, 0x14) {
        if v.len() >= 8 {
            saw_any = true;
            out.null_bearer_reason = Some(u64::from_le_bytes(v[0..8].try_into().ok()?));
        }
    }
    saw_any.then_some(out)
}

/// Encode `DSD_NOTIFY_DATA_SETTINGS` (`0x0034` on service `0x2A`) request:
/// - Optional `TLV 0x10` (`u8`): `data_service_switch` (`0/1`)
/// - Optional `TLV 0x11` (`u8`): `data_service_roaming_switch` (`0/1`)
///
/// Verified against SM8735 `libqmiservices.so` (`dsd_qmi_idl_service_object_v01` `enc@0x938b`)
/// and `libqcrilDataModule.so` `DSDModemEndPoint::setIsDataEnabled`/`setIsDataRoamingEnabled`.
pub fn encode_dsd_notify_data_settings(
    txn: u16,
    data_enabled: Option<bool>,
    roaming_enabled: Option<bool>,
) -> Vec<u8> {
    let mut b = StackTlvBuilder::<24>::new_request(txn, QMI_DSD_NOTIFY_DATA_SETTINGS);
    if let Some(en) = data_enabled {
        b.push_u8(0x10, u8::from(en));
    }
    if let Some(roam) = roaming_enabled {
        b.push_u8(0x11, u8::from(roam));
    }
    b.finish_vec()
}

/// Decode `WDS_PKT_SRVC_STATUS_IND` (`0x0022`) indication payload.
pub fn decode_wds_pkt_srvc_status_ind(payload: &[u8]) -> Option<WdsPktSrvcStatusInd> {
    let mut status_opt: Option<(u8, u8)> = None;
    let mut call_end_reason = None;
    let mut verbose_call_end_reason = None;
    let mut ip_family = None;

    for (tag, v) in TlvIter::new(payload) {
        match tag {
            0x01 if v.len() >= 2 => status_opt = Some((v[0], v[1])),
            0x10 => call_end_reason = read_u16_le(v, 0),
            0x11 if v.len() >= 4 => {
                if let (Some(vtype), Some(vreason)) = (read_u16_le(v, 0), read_u16_le(v, 2)) {
                    verbose_call_end_reason = Some((vtype, vreason));
                }
            }
            0x12 => ip_family = v.first().copied(),
            _ => {}
        }
    }

    let (status, reconfig_required) = status_opt?;
    Some(WdsPktSrvcStatusInd {
        status,
        reconfig_required,
        call_end_reason,
        verbose_call_end_reason,
        ip_family,
    })
}

/// Decode `WDS_EXTENDED_IP_CONFIG_IND` (`0x008C`) indication payload
/// (`TLV 0x10` `changed_ip_config`, `TLV 0x11` `extended_mask`).
pub fn decode_wds_extended_ip_config_ind(payload: &[u8]) -> Option<WdsExtendedIpConfigInd> {
    let mut out = WdsExtendedIpConfigInd::default();
    for (tag, v) in TlvIter::new(payload) {
        match tag {
            0x10 => out.changed_ip_config = read_u32_le(v, 0),
            0x11 => out.extended_mask = read_u32_le(v, 0),
            _ => {}
        }
    }
    if out.changed_ip_config.is_none() && out.extended_mask.is_none() {
        None
    } else {
        Some(out)
    }
}

/// Encode `WDS_GET_LTE_ATTACH_PDN_LIST` (`0x0094`) empty request.
pub fn encode_wds_get_lte_attach_pdn_list(txn: u16) -> Vec<u8> {
    StackTlvBuilder::<8>::new_request(txn, QMI_WDS_GET_LTE_ATTACH_PDN_LIST).finish_vec()
}

/// Decode `WDS_GET_LTE_ATTACH_PDN_LIST` (`0x0094`) response (`TLV 0x10`: `count(u8)` + `u16 LE[]`).
pub fn decode_wds_get_lte_attach_pdn_list(payload: &[u8]) -> Vec<u16> {
    let mut out = Vec::new();
    if !result_ok_or_absent(payload) {
        return out;
    }
    if let Some(v) = find_tlv(payload, 0x10) {
        if !v.is_empty() {
            let count = v[0] as usize;
            let mut off = 1usize;
            for _ in 0..count {
                if let Some(id) = read_u16_le(v, off) {
                    out.push(id);
                    off += 2;
                } else {
                    break;
                }
            }
        }
    }
    out
}

/// Encode SM8735 ephemeral `WDS_CREATE_PROFILE_SETTINGS` (`0x0027`) request.
///
/// Emits `TLV 0x01 = 0u8` (3GPP), `TLV 0x11` home `pdp_type` (`0=V4, 2=V6, 3=V4V6`),
/// `TLV 0x14` APN, `TLV 0x41` & `TLV 0x42` roam `pdp_type` (`u32 LE`),
/// `TLV 0x1D` `auth_type`, `TLV 0x1B`/`0x1C` credentials (only when `auth_type > 0`),
/// `TLV 0x8F = 0u8` (`is_persistent = false`), and `TLV 0xDD` `u64 LE apn_type_mask`.
#[allow(clippy::too_many_arguments)]
pub fn encode_wds_create_profile_ephemeral(
    txn: u16,
    apn: &str,
    pdp_type: u8,
    roam_pdp_type: u32,
    auth_type: u8,
    username: &str,
    password: &str,
    apn_type_mask: u64,
) -> Vec<u8> {
    let cap = 64 + apn.len() + username.len() + password.len();
    let mut b = TlvBuilder::new_request(txn, QMI_WDS_CREATE_PROFILE_SETTINGS, cap);
    b.push_u8(0x01, 0); // 3GPP
    b.push_u8(0x11, pdp_type);
    if !apn.is_empty() {
        b.push_str(0x14, apn);
    }
    b.push_u8(0x1D, auth_type);
    if auth_type > 0 {
        if !username.is_empty() {
            b.push_str(0x1B, username);
        }
        if !password.is_empty() {
            b.push_str(0x1C, password);
        }
    }
    b.push_u32(0x41, roam_pdp_type);
    b.push_u32(0x42, roam_pdp_type);
    b.push_u8(0x8F, 0); // is_persistent = false (ephemeral profile)
    b.push_u64(0xDD, apn_type_mask);
    b.finish()
}

/// Decode `WDS_CREATE_PROFILE_SETTINGS` (`0x0027`) response (`TLV 0x01: {profile_type, profile_index}`).
pub fn decode_wds_create_profile_resp(payload: &[u8]) -> Option<WdsProfileId> {
    if !result_ok_or_absent(payload) {
        return None;
    }
    let v = find_tlv(payload, 0x01)?;
    if v.len() < 2 {
        return None;
    }
    Some(WdsProfileId {
        profile_type: v[0],
        profile_index: v[1],
    })
}

/// Encode `WDS_DELETE_PROFILE` (`0x0029`) request (`TLV 0x01: {0u8 (3GPP), profile_index}`).
pub fn encode_wds_delete_profile(txn: u16, profile_index: u8) -> Vec<u8> {
    let mut b = StackTlvBuilder::<16>::new_request(txn, QMI_WDS_DELETE_PROFILE);
    b.push_raw(0x01, &[0u8, profile_index]);
    b.finish_vec()
}

/// Encode `WDS_GET_DEFAULT_PROFILE_NUM` (`0x0049`) request (`TLV 0x01: {0u8 (3GPP), 0u8 (EMBEDDED)}`).
pub fn encode_wds_get_default_profile_num(txn: u16) -> Vec<u8> {
    let mut b = StackTlvBuilder::<16>::new_request(txn, QMI_WDS_GET_DEFAULT_PROFILE_NUM);
    b.push_raw(0x01, &[0u8, 0u8]);
    b.finish_vec()
}

/// Decode `WDS_GET_DEFAULT_PROFILE_NUM` (`0x0049`) response (`TLV 0x01: u8 profile_index`).
pub fn decode_wds_get_default_profile_num_resp(payload: &[u8]) -> Option<u8> {
    if !result_ok_or_absent(payload) {
        return None;
    }
    find_tlv(payload, 0x01)?.first().copied()
}

/// Encode `WDS_SET_LTE_ATTACH_PDN_LIST` (`0x0093`) request (TLV `0x01`: count u8 + u16 LE profile IDs).
pub fn encode_wds_set_lte_attach_pdn_list(txn: u16, profile_ids: &[u16]) -> Vec<u8> {
    let count = profile_ids.len().min(u8::MAX as usize);
    let mut val = Vec::with_capacity(1 + count * 2);
    val.push(count as u8);
    for &pid in profile_ids.iter().take(count) {
        val.extend_from_slice(&pid.to_le_bytes());
    }
    let mut b = TlvBuilder::new_request(txn, QMI_WDS_SET_LTE_ATTACH_PDN_LIST, 4 + val.len());
    b.push_raw(0x01, &val);
    b.finish()
}

/// Encode `WDS_STOP_NETWORK_INTERFACE` (`0x0021`) request.
pub fn encode_wds_stop_network_iface(txn: u16, pkt_handle: u32) -> Vec<u8> {
    let mut b = StackTlvBuilder::<16>::new_request(txn, QMI_WDS_STOP_NETWORK_INTERFACE);
    b.push_u32(0x01, pkt_handle);
    b.finish_vec()
}

/// Encode `WDS_GET_RUNTIME_SETTINGS` (`0x002D`) request with the standard
/// IPv4/IPv6 + DNS + Gateway + P-CSCF + MTU bitmask (`TLV 0x10 = 0x0000_E718`).
pub fn encode_wds_get_runtime_settings(txn: u16) -> Vec<u8> {
    let mut b = StackTlvBuilder::<16>::new_request(txn, QMI_WDS_GET_RUNTIME_SETTINGS);
    b.push_u32(0x10, WDS_RUNTIME_SETTINGS_MASK);
    b.finish_vec()
}

/// Decode `WDS_START_NETWORK_INTERFACE` response payload.
///
/// Returns `Ok(pkt_data_handle)` from TLV `0x01` on success, or `Err(qmi_error)`
/// from TLV `0x02` (or `QMI_ERR_MALFORMED_MSG` if required TLVs are missing/corrupt).
pub fn decode_wds_start_resp(payload: &[u8]) -> Result<u32, u16> {
    let (res, err) = parse_qmi_result(payload).ok_or(QMI_ERR_MALFORMED_MSG)?;
    if res != QMI_RESULT_SUCCESS {
        return Err(err);
    }
    let handle_tlv = find_tlv(payload, 0x01).ok_or(QMI_ERR_MALFORMED_MSG)?;
    read_u32_le(handle_tlv, 0).ok_or(QMI_ERR_MALFORMED_MSG)
}

/// Single-pass decode of `WDS_GET_RUNTIME_SETTINGS` (`0x002D`) response payload.
pub fn decode_wds_runtime_settings(payload: &[u8]) -> Option<WdsRuntimeSettings> {
    if !result_ok_or_absent(payload) {
        return None;
    }
    let mut rt = WdsRuntimeSettings::default();
    for (tag, v) in TlvIter::new(payload) {
        match tag {
            0x15 => rt.dns_v4_primary = read_u32_le(v, 0),
            0x16 => rt.dns_v4_secondary = read_u32_le(v, 0),
            0x27 if v.len() >= 16 => {
                let mut a = [0u8; 16];
                a.copy_from_slice(&v[..16]);
                rt.dns_v6_primary = Some(a);
            }
            0x28 if v.len() >= 16 => {
                let mut a = [0u8; 16];
                a.copy_from_slice(&v[..16]);
                rt.dns_v6_secondary = Some(a);
            }
            0x1E => rt.ipv4_addr = read_u32_le(v, 0),
            0x20 => rt.ipv4_gateway = read_u32_le(v, 0),
            0x21 => rt.ipv4_subnet_mask = read_u32_le(v, 0),
            0x25 if v.len() >= 17 => {
                let mut a = [0u8; 16];
                a.copy_from_slice(&v[..16]);
                rt.ipv6_addr = Some((a, v[16]));
            }
            0x26 if v.len() >= 17 => {
                let mut a = [0u8; 16];
                a.copy_from_slice(&v[..16]);
                rt.ipv6_gateway = Some((a, v[16]));
            }
            0x29 => rt.mtu = read_u32_le(v, 0),
            0x22 if !v.is_empty() => {
                let count = v[0] as usize;
                for i in 0..count {
                    let start = 1 + i * 16;
                    if let Some(slice) = v.get(start..start + 16) {
                        let mut a = [0u8; 16];
                        a.copy_from_slice(slice);
                        rt.pcscf_v6.push(a);
                    }
                }
            }
            0x23 if !v.is_empty() => {
                let count = v[0] as usize;
                for i in 0..count {
                    if let Some(ip) = read_u32_le(v, 1 + i * 4) {
                        rt.pcscf_v4.push(ip);
                    }
                }
            }
            _ => {}
        }
    }
    Some(rt)
}

// ---------------------------------------------------------------------------
// VOICE (Voice Service — 0x09)
// ---------------------------------------------------------------------------

/// Decoded call entry from `VOICE_ALL_CALL_STATUS_IND` (`0x002E`) or
/// `VOICE_GET_ALL_CALL_INFO` (`0x002F`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VoiceCallInfo {
    pub call_id: u8,
    pub call_state: u8,
    pub call_type: u8,
    pub direction: u8,
    pub mode: u8,
    pub is_mpty: u8,
    pub als: u8,
}

/// Encode `VOICE_BIND_SUBSCRIPTION` (`0x0044`) request (TLV `0x01: u8 = subs_type`,
/// `0 = PRIMARY`, `1 = SECONDARY`).
pub fn encode_voice_bind_subscription(txn: u16, subs_type: u8) -> Vec<u8> {
    let mut b = StackTlvBuilder::<16>::new_request(txn, QMI_VOICE_BIND_SUBSCRIPTION);
    b.push_u8(0x01, subs_type);
    b.finish_vec()
}

/// Encode `VOICE_IND_REGISTER` (`0x0003`) request.
pub fn encode_voice_ind_register(txn: u16, reg_call_status: bool) -> Vec<u8> {
    let mut b = StackTlvBuilder::<16>::new_request(txn, QMI_VOICE_IND_REGISTER);
    b.push_u8(0x10, u8::from(reg_call_status));
    b.finish_vec()
}

/// Encode `VOICE_DIAL_CALL` (`0x0020`) request.
///
/// Encodes TLV `0x01` (calling number) and TLV `0x10` (`call_type`).
pub fn encode_voice_dial_call(txn: u16, number: &str, call_type: u8) -> Vec<u8> {
    let mut b = TlvBuilder::new_request(txn, QMI_VOICE_DIAL_CALL, 3 + number.len() + 4);
    b.push_str(0x01, number);
    b.push_u8(0x10, call_type);
    b.finish()
}

/// Encode emergency `VOICE_DIAL_CALL` (`0x0020`) with TLV `0x10 = 9` and TLV `0x14 = 1`.
pub fn encode_voice_dial_emergency(txn: u16, number: &str) -> Vec<u8> {
    let mut b = TlvBuilder::new_request(txn, QMI_VOICE_DIAL_CALL, 3 + number.len() + 8);
    b.push_str(0x01, number);
    b.push_u8(0x10, VOICE_CALL_TYPE_EMERGENCY);
    b.push_u8(0x14, 1);
    b.finish()
}

/// Encode `VOICE_END_CALL` (`0x0021`) request.
pub fn encode_voice_end_call(txn: u16, call_id: u8) -> Vec<u8> {
    let mut b = StackTlvBuilder::<16>::new_request(txn, QMI_VOICE_END_CALL);
    b.push_u8(0x01, call_id);
    b.finish_vec()
}

/// Encode `VOICE_ANSWER_CALL` (`0x0022`) request.
pub fn encode_voice_answer_call(txn: u16, call_id: u8) -> Vec<u8> {
    let mut b = StackTlvBuilder::<16>::new_request(txn, QMI_VOICE_ANSWER_CALL);
    b.push_u8(0x01, call_id);
    b.finish_vec()
}

/// Encode `VOICE_END_CALL` (`0x0021`) reject request with TLV `0x01 = call_id`.
pub fn encode_voice_reject_call(txn: u16, call_id: u8) -> Vec<u8> {
    encode_voice_end_call(txn, call_id)
}

/// Decoded USSD payload from `QMI_VOICE_USSD_IND` (`0x003E`) or `QMI_VOICE_ORIG_USSD` (`0x003A`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VoiceUssdMessage {
    /// Android `UssdModeType` (`0 = NOTIFY`, `1 = REQUEST`, `2 = NW_RELEASE`).
    pub mode_type: i32,
    pub dcs: u8,
    pub message: String,
}

/// Encode `QMI_VOICE_ORIG_USSD` (`0x003A`) request.
///
/// Encodes TLV `0x01` (`uss_info`): `uss_dcs: u8` (`0x01` = ASCII), `uss_len: u8`, `uss_data: [u8]`.
pub fn encode_voice_orig_ussd(txn: u16, ussd: &str) -> Vec<u8> {
    let bytes = ussd.as_bytes();
    let len = bytes.len().min(u8::MAX as usize);
    let mut uss_info = Vec::with_capacity(2 + len);
    uss_info.push(VOICE_USSD_DCS_ASCII);
    uss_info.push(len as u8);
    uss_info.extend_from_slice(&bytes[..len]);
    let mut b = TlvBuilder::new_request(txn, QMI_VOICE_ORIG_USSD, 3 + uss_info.len());
    b.push_raw(0x01, &uss_info);
    b.finish()
}

/// Encode `QMI_VOICE_ANSWER_USSD` (`0x003B`) request for replying to an active USSD menu.
///
/// Encodes TLV `0x01` (`uss_info`): `uss_dcs: u8` (`0x01` = ASCII), `uss_len: u8`, `uss_data: [u8]`.
pub fn encode_voice_answer_ussd(txn: u16, ussd: &str) -> Vec<u8> {
    let bytes = ussd.as_bytes();
    let len = bytes.len().min(u8::MAX as usize);
    let mut uss_info = Vec::with_capacity(2 + len);
    uss_info.push(VOICE_USSD_DCS_ASCII);
    uss_info.push(len as u8);
    uss_info.extend_from_slice(&bytes[..len]);
    let mut b = TlvBuilder::new_request(txn, QMI_VOICE_ANSWER_USSD, 3 + uss_info.len());
    b.push_raw(0x01, &uss_info);
    b.finish()
}

/// Encode `QMI_VOICE_CANCEL_USSD` (`0x003C`) request (empty payload).
pub fn encode_voice_cancel_ussd(txn: u16) -> Vec<u8> {
    StackTlvBuilder::<QMI_HDR_LEN>::new_request(txn, QMI_VOICE_CANCEL_USSD).finish_vec()
}

/// Decode `uss_info` TLV (`dcs: u8`, `len: u8`, `data: [u8]`) into `(dcs, message)`.
pub fn decode_voice_uss_info_tlv(tlv: &[u8]) -> Option<(u8, String)> {
    if tlv.len() < 2 {
        return None;
    }
    let dcs = tlv[0];
    let uss_len = (tlv[1] as usize).min(tlv.len() - 2);
    let data = &tlv[2..2 + uss_len];
    let message = if (dcs == 0x03 || dcs == 0x04) && data.len() >= 2 && data.len() % 2 == 0 {
        let units = data
            .chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]));
        core::char::decode_utf16(units)
            .map(|r| r.unwrap_or(core::char::REPLACEMENT_CHARACTER))
            .collect()
    } else {
        String::from_utf8_lossy(data).into_owned()
    };
    Some((dcs, message))
}

/// Decode UTF-16LE `uss_data_utf16` TLV (`len_bytes: u8` + `u16` LE pairs).
fn decode_voice_uss_utf16_tlv(tlv: &[u8]) -> Option<(u8, String)> {
    if tlv.len() < 3 {
        return None;
    }
    let byte_len = (tlv[0] as usize).min(tlv.len() - 1);
    let data = &tlv[1..1 + byte_len];
    if data.len() < 2 || data.len() % 2 != 0 {
        return None;
    }
    let units = data
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]));
    let message: String = core::char::decode_utf16(units)
        .map(|r| r.unwrap_or(core::char::REPLACEMENT_CHARACTER))
        .collect();
    Some((0x03, message))
}

/// Decode optional `failure_cause` (`TLV 0x10: u16 LE`) from a failed
/// `QMI_VOICE_ORIG_USSD` (`0x003A`), `QMI_VOICE_ANSWER_USSD` (`0x003B`),
/// or `QMI_VOICE_ORIG_USSD_NO_WAIT_IND` (`0x0043`) payload.
pub fn decode_voice_ussd_failure_cause(payload: &[u8]) -> Option<u16> {
    let raw = find_tlv(payload, 0x10)?;
    if raw.len() >= 2 {
        Some(u16::from_le_bytes([raw[0], raw[1]]))
    } else if raw.len() == 1 {
        Some(raw[0] as u16)
    } else {
        None
    }
}

/// Map a failed QMI Voice USSD response (`qmi_err` + optional `failure_cause`)
/// to an Android `UssdModeType` (`2 = NW_RELEASE`, `4 = NOT_SUPPORTED`, `5 = NW_TIMEOUT`).
pub fn map_voice_ussd_error_mode(qmi_err: u16, failure_cause: Option<u16>) -> i32 {
    if qmi_err == 0x005E || matches!(failure_cause, Some(29 | 50 | 63 | 69 | 127)) {
        return 4; // UssdModeType::NOT_SUPPORTED
    }
    if qmi_err == 0x005D || matches!(failure_cause, Some(102 | 1002 | 1003)) {
        return 5; // UssdModeType::NW_TIMEOUT
    }
    2 // UssdModeType::NW_RELEASE
}

/// Decode `QMI_VOICE_USSD_IND` (`0x003E`), `QMI_VOICE_USSD_RELEASE_IND` (`0x003F`),
/// `QMI_VOICE_ORIG_USSD` (`0x003A`) response, or `QMI_VOICE_ORIG_USSD_NO_WAIT_IND` (`0x0043`).
///
/// QMI Voice v02 `ussd_notification_type_enum_v02` (`TLV 0x01` in `0x003E`) is 1-based:
/// - `1` (`NO_ACTION_REQUIRED`) -> Android `UssdModeType::NOTIFY` (`0`)
/// - `2` (`ACTION_REQUIRED`) -> Android `UssdModeType::REQUEST` (`1`)
///
/// In `QMI_VOICE_ORIG_USSD` (`0x003A`) / `NO_WAIT_IND` (`0x0043`), USSD text is carried
/// in `TLV 0x12` (`uss_data_info`) or `TLV 0x15`/`0x14` (`uss_data_utf16`), NOT `TLV 0x10`
/// (which is `failure_cause`). On QMI failure (`res != 0`), synthesizes an error
/// `UssdModeType` (`NW_RELEASE` / `NOT_SUPPORTED` / `NW_TIMEOUT`) so Android's
/// `MMIDialogActivity` terminates cleanly instead of hanging indefinitely.
pub fn decode_voice_ussd(msg_id: u16, payload: &[u8]) -> Option<VoiceUssdMessage> {
    if msg_id == QMI_VOICE_USSD_RELEASE_IND {
        return Some(VoiceUssdMessage {
            mode_type: 2, // UssdModeType::NW_RELEASE
            dcs: VOICE_USSD_DCS_ASCII,
            message: String::new(),
        });
    }
    if msg_id == QMI_VOICE_ORIG_USSD || msg_id == QMI_VOICE_ORIG_USSD_NO_WAIT_IND {
        if !result_ok_or_absent(payload) {
            let qmi_err = parse_qmi_result(payload).map(|(_, e)| e).unwrap_or(0);
            let failure_cause = decode_voice_ussd_failure_cause(payload);
            return Some(VoiceUssdMessage {
                mode_type: map_voice_ussd_error_mode(qmi_err, failure_cause),
                dcs: VOICE_USSD_DCS_ASCII,
                message: String::new(),
            });
        }
        let (dcs, message) = find_tlv(payload, 0x12)
            .and_then(decode_voice_uss_info_tlv)
            .or_else(|| find_tlv(payload, 0x15).and_then(decode_voice_uss_utf16_tlv))
            .or_else(|| find_tlv(payload, 0x14).and_then(decode_voice_uss_utf16_tlv))?;
        return Some(VoiceUssdMessage {
            mode_type: 0,
            dcs,
            message,
        });
    }

    let notif = find_tlv(payload, 0x01).and_then(|v| v.first().copied());
    let uss = find_tlv(payload, 0x10)
        .and_then(decode_voice_uss_info_tlv)
        .or_else(|| find_tlv(payload, 0x11).and_then(decode_voice_uss_utf16_tlv));
    if notif.is_none() && uss.is_none() {
        return None;
    }
    let mode_type = match notif.unwrap_or(1) {
        0 | 1 => 0, // NO_ACTION_REQUIRED -> NOTIFY
        2 => 1,     // ACTION_REQUIRED -> REQUEST (interactive menu)
        3 => 2,     // TERMINATED_BY_NETWORK -> NW_RELEASE
        4 => 3,     // OTHER_LOCAL_CLIENT
        5 => 4,     // OPERATION_NOT_SUPPORTED
        6 => 5,     // NETWORK_TIME_OUT
        _ => 0,
    };
    let (dcs, message) = uss.unwrap_or((VOICE_USSD_DCS_ASCII, String::new()));
    Some(VoiceUssdMessage {
        mode_type,
        dcs,
        message,
    })
}

/// Encode `VOICE_GET_ALL_CALL_INFO` (`0x002F`) request.
pub fn encode_voice_get_all_call_info(txn: u16) -> Vec<u8> {
    StackTlvBuilder::<QMI_HDR_LEN>::new_request(txn, QMI_VOICE_GET_ALL_CALL_INFO).finish_vec()
}

/// Encode `VOICE_START_CONT_DTMF` (`0x0029`) request (`TLV 0x01`: `call_id`, `digit`).
pub fn encode_voice_start_cont_dtmf(txn: u16, call_id: u8, digit: u8) -> Vec<u8> {
    let mut b = StackTlvBuilder::<16>::new_request(txn, QMI_VOICE_START_CONT_DTMF);
    b.push_raw(0x01, &[call_id, digit]);
    b.finish_vec()
}

/// Encode `VOICE_STOP_CONT_DTMF` (`0x002A`) request (`TLV 0x01`: `call_id`).
pub fn encode_voice_stop_cont_dtmf(txn: u16, call_id: u8) -> Vec<u8> {
    let mut b = StackTlvBuilder::<16>::new_request(txn, QMI_VOICE_STOP_CONT_DTMF);
    b.push_u8(0x01, call_id);
    b.finish_vec()
}

/// Encode `VOICE_MANAGE_CALLS` (`0x0031`) request (`TLV 0x01`: `sups_type`, optional `TLV 0x10`: `call_id`).
pub fn encode_voice_manage_calls(txn: u16, sups_type: u8, call_id: Option<u8>) -> Vec<u8> {
    let mut b = StackTlvBuilder::<24>::new_request(txn, QMI_VOICE_MANAGE_CALLS);
    b.push_u8(0x01, sups_type);
    if let Some(cid) = call_id {
        b.push_u8(0x10, cid);
    }
    b.finish_vec()
}

/// Decode `VOICE_ALL_CALL_STATUS_IND` (`0x002E`) or `VOICE_GET_ALL_CALL_INFO` (`0x002F`)
/// call list (`TLV 0x10`).
pub fn decode_voice_all_call_info(payload: &[u8]) -> Option<Vec<VoiceCallInfo>> {
    if !result_ok_or_absent(payload) {
        return None;
    }
    let val = find_tlv(payload, 0x10)?;
    if val.is_empty() {
        return None;
    }
    let num = val[0] as usize;
    let mut out = Vec::with_capacity(num.min(16));
    let mut off = 1usize;
    for _ in 0..num {
        if off + 7 > val.len() {
            return None;
        }
        out.push(VoiceCallInfo {
            call_id: val[off],
            call_state: val[off + 1],
            call_type: val[off + 2],
            direction: val[off + 3],
            mode: val[off + 4],
            is_mpty: val[off + 5],
            als: val[off + 6],
        });
        off += 7;
    }
    Some(out)
}

// ---------------------------------------------------------------------------
// WMS (Wireless Messaging Service — 0x05)
// ---------------------------------------------------------------------------

/// Decoded MT SMS from `WMS_EVENT_REPORT_IND` (`0x0001`, `TLV 0x11`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WmsMtMessage {
    pub ack_indicator: u8,
    pub transaction_id: u32,
    pub format: u8,
    pub pdu_hex: String,
}

/// Encode `WMS_BIND_SUBSCRIPTION` (`0x004C`) request (TLV `0x01: u8 = slot`,
/// `0 = PRIMARY`, `1 = SECONDARY`).
///
/// Preserves the `u32` parameter type for existing callers while encoding the
/// binary-verified 1-byte `u8` TLV payload on the wire.
pub fn encode_wms_bind_subscription(txn: u16, subs_type: u32) -> Vec<u8> {
    let mut b = StackTlvBuilder::<16>::new_request(txn, QMI_WMS_BIND_SUBSCRIPTION);
    b.push_u8(0x01, subs_type as u8);
    b.finish_vec()
}

/// Encode `WMS_SET_PRIMARY_CLIENT` (`0x0045`) request (TLV `0x01: u8 = 1`).
pub fn encode_wms_set_primary_client(txn: u16, primary: bool) -> Vec<u8> {
    let mut b = StackTlvBuilder::<16>::new_request(txn, QMI_WMS_SET_PRIMARY_CLIENT);
    b.push_u8(0x01, u8::from(primary));
    b.finish_vec()
}

/// Decoded SMSC address from `WMS_GET_SMSC_ADDRESS` (`0x0034`) TLV `0x01`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WmsSmscAddress {
    pub addr_type: String,
    pub digits: String,
}

/// Encode `WMS_GET_SMSC_ADDRESS` (`0x0034`) request (empty TLV payload).
pub fn encode_wms_get_smsc_address(txn: u16) -> Vec<u8> {
    StackTlvBuilder::<QMI_HDR_LEN>::new_request(txn, QMI_WMS_GET_SMSC_ADDRESS).finish_vec()
}

/// Decode `WMS_GET_SMSC_ADDRESS` (`0x0034`) response TLV `0x01` (`smsc_address`):
/// fixed 3-byte ASCII `smsc_address_type[3]` (e.g. `"145"`), followed by
/// `digits_len: u8`, followed by `digits[digits_len]`.
pub fn decode_wms_get_smsc_address(payload: &[u8]) -> Option<WmsSmscAddress> {
    if !result_ok_or_absent(payload) {
        return None;
    }
    let val = find_tlv(payload, 0x01)?;
    if val.len() < 4 {
        return None;
    }
    let addr_type = core::str::from_utf8(&val[0..3]).ok()?;
    let digits_len = val[3] as usize;
    let digits_end = 4usize.checked_add(digits_len)?;
    if digits_end > val.len() {
        return None;
    }
    let digits = core::str::from_utf8(&val[4..digits_end]).ok()?;
    Some(WmsSmscAddress {
        addr_type: String::from(addr_type),
        digits: String::from(digits),
    })
}

/// Encode `WMS_SET_SMSC_ADDRESS` (`0x0035`) request.
///
/// - TLV `0x01`: raw ASCII `smsc_address_digits` (no length prefix, no NUL).
/// - Optional TLV `0x10`: raw 3-char ASCII `smsc_address_type` (no length prefix, no NUL).
pub fn encode_wms_set_smsc_address(txn: u16, addr_type: &str, digits: &str) -> Vec<u8> {
    let type_bytes = addr_type.as_bytes();
    let type_take = type_bytes.len().min(3);
    let cap = 8 + digits.len() + type_take;
    let mut b = TlvBuilder::new_request(txn, QMI_WMS_SET_SMSC_ADDRESS, cap);
    b.push_str(0x01, digits);
    if type_take > 0 {
        b.push_raw(0x10, &type_bytes[..type_take]);
    }
    b.finish()
}

/// Encode `WMS_SET_ROUTES` (`0x0032`) request for `(message_type, message_class, route_storage, route_value)`.
pub fn encode_wms_set_routes(txn: u16, routes: &[(u8, u8, u8, u8)]) -> Vec<u8> {
    let count = routes.len().min(64);
    let mut val = Vec::with_capacity(2 + count * 4);
    val.extend_from_slice(&(count as u16).to_le_bytes());
    for &(msg_type, msg_class, storage, route_val) in routes.iter().take(count) {
        val.push(msg_type);
        val.push(msg_class);
        val.push(storage);
        val.push(route_val);
    }
    let mut b = TlvBuilder::new_request(txn, QMI_WMS_SET_ROUTES, 3 + val.len());
    b.push_raw(0x01, &val);
    b.finish()
}

/// Encode `WMS_SET_EVENT_REPORT` (`0x0001`) request (`TLV 0x10`: `report_mt_message`).
pub fn encode_wms_set_event_report(txn: u16, report_mt: bool) -> Vec<u8> {
    let mut b = StackTlvBuilder::<16>::new_request(txn, QMI_WMS_SET_EVENT_REPORT);
    b.push_u8(0x10, u8::from(report_mt));
    b.finish_vec()
}

/// Encode `WMS_IND_REGISTER` (`0x0047`) request.
pub fn encode_wms_ind_register(txn: u16, reg_transport_layer: bool) -> Vec<u8> {
    let mut b = StackTlvBuilder::<16>::new_request(txn, QMI_WMS_IND_REGISTER);
    b.push_u8(0x10, u8::from(reg_transport_layer));
    b.finish_vec()
}

/// Decode `WMS_EVENT_REPORT_IND` (`0x0001`) MT SMS payload (`TLV 0x11`) and encode
/// raw PDU bytes to uppercase hex using `hex_encode_pdu_upper`.
pub fn decode_wms_event_report_ind(payload: &[u8]) -> Option<WmsMtMessage> {
    let val = find_tlv(payload, 0x11)?;
    if val.len() < 8 {
        return None;
    }
    let ack_indicator = val[0];
    let transaction_id = read_u32_le(val, 1)?;
    let format = val[5];
    let data_len = read_u16_le(val, 6)? as usize;
    let tpdu = val.get(8..8usize.checked_add(data_len)?)?;
    let pdu_hex = if format == WMS_FORMAT_3GPP {
        let mut full = Vec::with_capacity(tpdu.len() + 16);
        if let Some(sc) = find_tlv(payload, 0x15) {
            if sc.len() >= 2 && (sc[0] as usize) + 1 == sc.len() && (sc[1] & 0x80) != 0 {
                full.extend_from_slice(sc);
            } else {
                full.push(0x00);
            }
        } else {
            full.push(0x00);
        }
        full.extend_from_slice(tpdu);
        hex_encode_pdu_upper(&full)
    } else {
        hex_encode_pdu_upper(tpdu)
    };
    Some(WmsMtMessage {
        ack_indicator,
        transaction_id,
        format,
        pdu_hex,
    })
}

/// Encode `WMS_RAW_SEND` (`0x0020`) request for a 3GPP SMS PDU.
///
/// TLV `0x01` layout: `format: u8 (0x06)` + `raw_len: u16 LE` + `pdu: [u8]`.
pub fn encode_wms_raw_send(txn: u16, pdu: &[u8]) -> Vec<u8> {
    let pdu_len = pdu.len().min((u16::MAX as usize) - 3);
    let mut val = Vec::with_capacity(3 + pdu_len);
    val.push(WMS_FORMAT_3GPP);
    val.extend_from_slice(&(pdu_len as u16).to_le_bytes());
    val.extend_from_slice(&pdu[..pdu_len]);

    let mut b = TlvBuilder::new_request(txn, QMI_WMS_RAW_SEND, 3 + val.len());
    b.push_raw(0x01, &val);
    b.finish()
}

/// Encode `WMS_RAW_SEND` (`0x0020`) from an ASCII hex PDU string using `hex_decode_pdu`.
pub fn encode_wms_raw_send_hex(txn: u16, hex_pdu: &str) -> Option<Vec<u8>> {
    let pdu = hex_decode_pdu(hex_pdu)?;
    Some(encode_wms_raw_send(txn, &pdu))
}

/// Decoded `WMS_RAW_SEND` (`0x0020`) response TLVs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct WmsRawSendResp {
    /// Standard QMI Result TLV `0x02`: `(result, error)`.
    pub qmi_result: Option<(u16, u16)>,
    /// TLV `0x01`: SMS message ID (`u16` LE).
    pub msg_id: Option<u16>,
    /// TLV `0x10`: cause code (`u16` LE).
    pub cause_code: Option<u16>,
    /// TLV `0x11`: error class (`u8`).
    pub error_class: Option<u8>,
    /// TLV `0x12` bytes `0..2`: 3GPP RP-Cause (`u16` LE).
    pub rp_cause: Option<u16>,
    /// TLV `0x12` byte `2`: 3GPP TP-Cause (`u8`).
    pub tp_cause: Option<u8>,
    /// TLV `0x13`: delivery failure type (`u8`).
    pub delivery_failure_type: Option<u8>,
    /// TLV `0x14`: delivery failure cause (`u8`).
    pub delivery_failure_cause: Option<u8>,
}

/// Decode `WMS_RAW_SEND` (`0x0020`) response payload.
///
/// Parses TLV `0x02` (`qmi_result`), TLV `0x01` (`u16 LE msg_id`),
/// TLV `0x10` (`u16 LE cause_code`), TLV `0x11` (`u8 error_class`),
/// TLV `0x12` (`u16 LE rp_cause` + `u8 tp_cause`, 3 bytes total),
/// TLV `0x13` (`u8 delivery_failure_type`), and TLV `0x14` (`u8 delivery_failure_cause`).
pub fn decode_wms_raw_send_resp(payload: &[u8]) -> WmsRawSendResp {
    let mut resp = WmsRawSendResp {
        qmi_result: parse_qmi_result(payload),
        ..WmsRawSendResp::default()
    };
    for (tag, v) in TlvIter::new(payload) {
        match tag {
            0x01 => resp.msg_id = read_u16_le(v, 0),
            0x10 => resp.cause_code = read_u16_le(v, 0),
            0x11 => resp.error_class = v.first().copied(),
            0x12 if v.len() >= 3 => {
                resp.rp_cause = read_u16_le(v, 0);
                resp.tp_cause = Some(v[2]);
            }
            0x13 => resp.delivery_failure_type = v.first().copied(),
            0x14 => resp.delivery_failure_cause = v.first().copied(),
            _ => {}
        }
    }
    resp
}

/// Encode `WMS_SEND_ACK` (`0x0037`) request for a received 3GPP SMS.
///
/// TLV `0x01` layout: `txn_id: u32 LE` + `protocol: u8 (0x01 = 3GPP)` + `success: u8`.
pub fn encode_wms_send_ack(txn: u16, msg_id: u32, success: bool) -> Vec<u8> {
    encode_wms_send_ack_full(txn, msg_id, WMS_DOMAIN_GW, success, None, None)
}

/// Encode `WMS_SEND_ACK` (`0x0037`) request with optional 3GPP failure cause and IMS flag.
///
/// - TLV `0x01`: `{txn_id: u32 LE, protocol: u8, success: u8}`
/// - TLV `0x11`: `[rp_cause: u8, tp_cause: u8]` (only when `!success && protocol == 0x01`;
///   never emits TLV `0x10`, and omits TLV `0x11` when `success == true`)
/// - Optional TLV `0x12`: `sms_on_ims: u8`
pub fn encode_wms_send_ack_full(
    txn: u16,
    txn_id: u32,
    protocol: u8,
    success: bool,
    failure_3gpp: Option<(u8, u8)>,
    sms_on_ims: Option<bool>,
) -> Vec<u8> {
    let mut ack = [0u8; 6];
    ack[0..4].copy_from_slice(&txn_id.to_le_bytes());
    ack[4] = protocol;
    ack[5] = u8::from(success);

    let mut b = StackTlvBuilder::<32>::new_request(txn, QMI_WMS_SEND_ACK);
    b.push_raw(0x01, &ack);
    if !success && protocol == WMS_DOMAIN_GW {
        if let Some((rp_cause, tp_cause)) = failure_3gpp {
            b.push_raw(0x11, &[rp_cause, tp_cause]);
        }
    }
    if let Some(on_ims) = sms_on_ims {
        b.push_u8(0x12, u8::from(on_ims));
    }
    b.finish_vec()
}

// ---------------------------------------------------------------------------
// Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn make_resp_payload(result: u16, error: u16, extra_tlvs: &[(u8, &[u8])]) -> Vec<u8> {
        let mut b = TlvBuilder::new(QMI_CTRL_RESP, 1, 0);
        let mut res_bytes = [0u8; 4];
        res_bytes[0..2].copy_from_slice(&result.to_le_bytes());
        res_bytes[2..4].copy_from_slice(&error.to_le_bytes());
        b.push_raw(QMI_TLV_RESULT, &res_bytes);
        for &(tag, val) in extra_tlvs {
            b.push_raw(tag, val);
        }
        let frame = b.finish();
        frame[QMI_HDR_LEN..].to_vec()
    }

    #[test]
    fn test_header_and_frame_roundtrip() {
        let mut b = TlvBuilder::new(QMI_CTRL_IND, 0x1234, 0x5678);
        b.push_u8(0x01, 0xAA);
        b.push_u16(0x10, 0xBEEF);
        b.push_u32(0x11, 0xDEAD_C0DE);
        let frame = b.finish();

        let (hdr, payload) = decode_frame(&frame).expect("valid frame");
        assert_eq!(hdr.ctrl_flags, QMI_CTRL_IND);
        assert_eq!(hdr.txn_id, 0x1234);
        assert_eq!(hdr.msg_id, 0x5678);
        assert_eq!(hdr.tlv_len as usize, payload.len());
        assert_eq!(find_tlv(payload, 0x01), Some(&[0xAA][..]));
        assert_eq!(find_tlv(payload, 0x10), Some(&0xBEEFu16.to_le_bytes()[..]));
        assert_eq!(
            find_tlv(payload, 0x11),
            Some(&0xDEAD_C0DEu32.to_le_bytes()[..])
        );
        assert_eq!(find_tlv(payload, 0xFF), None);
    }

    #[test]
    fn test_stack_tlv_builder_and_overflow() {
        let mut sb = StackTlvBuilder::<16>::new_request(42, QMI_DMS_SET_OPERATING_MODE);
        sb.push_u8(0x01, DMS_OP_MODE_LOW_POWER);
        let slice = sb.finish_slice().expect("fits in 16 bytes");
        let (hdr, payload) = decode_frame(slice).unwrap();
        assert_eq!(hdr.txn_id, 42);
        assert_eq!(hdr.msg_id, QMI_DMS_SET_OPERATING_MODE);
        assert_eq!(find_tlv(payload, 0x01), Some(&[DMS_OP_MODE_LOW_POWER][..]));

        let mut tiny = StackTlvBuilder::<8>::new_request(1, 1);
        tiny.push_u32(0x01, 0x1234_5678);
        assert!(tiny.finish_slice().is_none());
    }

    #[test]
    fn test_malformed_frames_and_tlvs() {
        assert!(QmiHeader::decode(&[]).is_none());
        assert!(QmiHeader::decode(&[0x00, 0x01, 0x02]).is_none());
        assert!(decode_frame(&[0x00; 6]).is_none());

        let truncated_frame = [QMI_CTRL_RESP, 0x01, 0x00, 0x20, 0x00, 0x0A, 0x00, 0x01, 0x00];
        assert!(decode_frame(&truncated_frame).is_none());
        assert_eq!(find_tlv(&[0x01, 0x00], 0x01), None);

        let bad_tlv = [0x01, 0x32, 0x00, 0xAA, 0xBB];
        assert_eq!(find_tlv(&bad_tlv, 0x01), None);
        assert_eq!(find_tlv(&bad_tlv, 0x02), None);

        let short_res = [QMI_TLV_RESULT, 0x02, 0x00, 0x00, 0x00];
        assert_eq!(parse_qmi_result(&short_res), None);
    }

    #[test]
    fn test_dms_codecs() {
        let f_get = encode_dms_get_operating_mode(7);
        let (h, p) = decode_frame(&f_get).unwrap();
        assert_eq!(
            h,
            QmiHeader::new(QMI_CTRL_REQ, 7, QMI_DMS_GET_OPERATING_MODE, 0)
        );
        assert!(p.is_empty());

        let f_set = encode_dms_set_operating_mode(8, DMS_OP_MODE_SHUTDOWN);
        let (h, p) = decode_frame(&f_set).unwrap();
        assert_eq!(h.msg_id, QMI_DMS_SET_OPERATING_MODE);
        assert_eq!(find_tlv(p, 0x01), Some(&[DMS_OP_MODE_SHUTDOWN][..]));

        let f_bind = encode_dms_bind_subscription(81, 1);
        let (h, p) = decode_frame(&f_bind).unwrap();
        assert_eq!(h.msg_id, 0x0054);
        assert_eq!(find_tlv(p, 0x01), Some(&1u32.to_le_bytes()[..]));

        let resp_ok = make_resp_payload(
            0,
            0,
            &[
                (0x01, &[DMS_OP_MODE_ONLINE]),
                (0x10, &0x0004u16.to_le_bytes()),
                (0x11, &[1]),
            ],
        );
        assert_eq!(decode_dms_operating_mode(&resp_ok), Some(DMS_OP_MODE_ONLINE));
        assert_eq!(
            decode_dms_operating_mode_info(&resp_ok),
            Some(DmsOperatingModeInfo {
                operating_mode: DMS_OP_MODE_ONLINE,
                offline_reason: Some(0x0004),
                hardware_controlled_mode: Some(1),
            })
        );

        let f_evt = encode_dms_set_event_report(11, true);
        assert_eq!(decode_frame(&f_evt).unwrap().0.msg_id, QMI_DMS_SET_EVENT_REPORT);
        let f_ind = encode_dms_indication_register(12);
        assert_eq!(decode_frame(&f_ind).unwrap().0.msg_id, QMI_DMS_INDICATION_REGISTER);

        let resp_err = make_resp_payload(1, 0x001A, &[(0x01, &[0x00])]);
        assert_eq!(decode_dms_operating_mode(&resp_err), None);

        let f_rev = encode_dms_get_device_rev(9);
        assert_eq!(decode_frame(&f_rev).unwrap().0.msg_id, QMI_DMS_GET_DEVICE_REV_ID);

        let f_ser = encode_dms_get_serial_numbers(10);
        assert_eq!(
            decode_frame(&f_ser).unwrap().0.msg_id,
            QMI_DMS_GET_DEVICE_SERIAL_NUMBERS
        );

        let imei_resp = make_resp_payload(
            0,
            0,
            &[
                (0x10, b"12345678\0"),
                (0x11, b" 867530901234567\0\xFF"),
                (0x12, b"A1000000123456"),
                (0x13, b"01"),
            ],
        );
        assert_eq!(
            decode_dms_imei(&imei_resp).as_deref(),
            Some("867530901234567")
        );
        let serials = decode_dms_serial_numbers(&imei_resp).unwrap();
        assert_eq!(serials.esn.as_deref(), Some("12345678"));
        assert_eq!(serials.imei.as_deref(), Some("867530901234567"));
        assert_eq!(serials.meid.as_deref(), Some("A1000000123456"));
        assert_eq!(serials.imei_svn.as_deref(), Some("01"));

        let empty_imei = make_resp_payload(0, 0, &[(0x11, b"\0\0")]);
        assert_eq!(decode_dms_imei(&empty_imei), None);

        let invalid_utf8 = make_resp_payload(0, 0, &[(0x11, &[0xFF, 0xFE])]);
        assert_eq!(decode_dms_imei(&invalid_utf8), None);
    }

    #[test]
    fn test_nas_codecs() {
        let f_bind = encode_nas_bind_subscription(10, 0);
        let (h, p) = decode_frame(&f_bind).unwrap();
        assert_eq!(h.msg_id, 0x0045);
        assert_eq!(find_tlv(p, 0x01), Some(&[0u8][..]));

        // UIM_GET_SLOTS_STATUS (0x0047) with 10-byte entry header (u32 LE card/slot status).
        let mut slots_tlv = Vec::new();
        slots_tlv.push(2); // 2 slots
        slots_tlv.extend_from_slice(&2u32.to_le_bytes()); // card PRESENT
        slots_tlv.extend_from_slice(&1u32.to_le_bytes()); // slot ACTIVE
        slots_tlv.push(1); // logical slot 1
        slots_tlv.push(2); // iccid_len
        slots_tlv.extend_from_slice(&[0x98, 0x26]);
        slots_tlv.extend_from_slice(&1u32.to_le_bytes()); // card ABSENT
        slots_tlv.extend_from_slice(&0u32.to_le_bytes()); // slot INACTIVE
        slots_tlv.push(2); // logical slot 2
        slots_tlv.push(0); // iccid_len
        let slots_payload = make_resp_payload(0, 0, &[(0x10, &slots_tlv)]);
        let decoded_slots = decode_uim_slots_status(&slots_payload).unwrap();
        assert_eq!(decoded_slots.len(), 2);
        assert_eq!(decoded_slots[0].physical_card_status, 2);
        assert_eq!(decoded_slots[0].physical_slot_status, 1);
        assert_eq!(decoded_slots[0].logical_slot, 1);
        assert_eq!(decoded_slots[0].iccid, vec![0x98, 0x26]);
        assert_eq!(decoded_slots[1].physical_card_status, 1);
        assert_eq!(decoded_slots[1].physical_slot_status, 0);
        assert_eq!(decoded_slots[1].logical_slot, 2);
        assert!(decoded_slots[1].iccid.is_empty());

        let f_scan_default = encode_nas_perform_network_scan(11, None);
        let (h, p) = decode_frame(&f_scan_default).unwrap();
        assert_eq!(h.msg_id, 0x0021);
        assert!(p.is_empty());

        let f_scan_nr = encode_nas_perform_network_scan(12, Some(0x17));
        let (h, p) = decode_frame(&f_scan_nr).unwrap();
        assert_eq!(h.msg_id, 0x0021);
        assert_eq!(find_tlv(p, 0x10), Some(&[0x17u8][..]));

        let mut scan_info_tlv = Vec::new();
        scan_info_tlv.extend_from_slice(&1u16.to_le_bytes()); // count = 1
        scan_info_tlv.extend_from_slice(&510u16.to_le_bytes()); // mcc
        scan_info_tlv.extend_from_slice(&10u16.to_le_bytes()); // mnc
        scan_info_tlv.push(0x01); // status
        scan_info_tlv.push(9); // desc_len
        scan_info_tlv.extend_from_slice(b"Telkomsel");

        let mut scan_rat_tlv = Vec::new();
        scan_rat_tlv.extend_from_slice(&1u16.to_le_bytes()); // count = 1
        scan_rat_tlv.extend_from_slice(&510u16.to_le_bytes());
        scan_rat_tlv.extend_from_slice(&10u16.to_le_bytes());
        scan_rat_tlv.push(0x08); // LTE

        let scan_resp = make_resp_payload(
            0,
            0,
            &[(0x10, &scan_info_tlv), (0x11, &scan_rat_tlv)],
        );
        let parsed_scan = parse_nas_network_scan_resp(&scan_resp).unwrap();
        assert_eq!(parsed_scan.networks.len(), 1);
        assert_eq!(parsed_scan.networks[0].mcc, 510);
        assert_eq!(parsed_scan.networks[0].mnc, 10);
        assert_eq!(parsed_scan.networks[0].network_status, 0x01);
        assert_eq!(parsed_scan.networks[0].description, "Telkomsel");
        assert_eq!(parsed_scan.rats.len(), 1);
        assert_eq!(parsed_scan.rats[0].rat, 0x08);

        let f_reg = encode_nas_initiate_network_register_full(
            13,
            2,
            Some((510, 10, 8)),
            Some(1),
            Some(0),
        );
        let (h, p) = decode_frame(&f_reg).unwrap();
        assert_eq!(h.msg_id, 0x0022);
        assert_eq!(find_tlv(p, 0x01), Some(&[2u8][..]));
        let manual_tlv = find_tlv(p, 0x10).unwrap();
        assert_eq!(manual_tlv.len(), 5);
        assert_eq!(read_u16_le(manual_tlv, 0), Some(510));
        assert_eq!(read_u16_le(manual_tlv, 2), Some(10));
        assert_eq!(manual_tlv[4], 8);
        assert_eq!(find_tlv(p, 0x11), Some(&[1u8][..]));
        assert_eq!(find_tlv(p, 0x12), Some(&[0u8][..]));

        assert_eq!(
            decode_frame(&encode_nas_get_serving_system(1)).unwrap().0.msg_id,
            QMI_NAS_GET_SERVING_SYSTEM
        );
        assert_eq!(
            decode_frame(&encode_nas_get_sys_info(2)).unwrap().0.msg_id,
            QMI_NAS_GET_SYS_INFO
        );
        assert_eq!(
            decode_frame(&encode_nas_get_sig_info(3)).unwrap().0.msg_id,
            QMI_NAS_GET_SIG_INFO
        );
        assert_eq!(
            decode_frame(&encode_nas_get_cell_location_info(4)).unwrap().0.msg_id,
            QMI_NAS_GET_CELL_LOCATION_INFO
        );

        let f_net_sel = encode_nas_set_net_sel_pref(50, true, 510, 10);
        let (h, p) = decode_frame(&f_net_sel).unwrap();
        assert_eq!(h.msg_id, QMI_NAS_SET_SYSTEM_SELECTION_PREFERENCE);
        let net_sel_tlv = find_tlv(p, 0x16).unwrap();
        assert_eq!(net_sel_tlv.len(), 5);
        assert_eq!(net_sel_tlv[0], 1);
        assert_eq!(read_u16_le(net_sel_tlv, 1), Some(510));
        assert_eq!(read_u16_le(net_sel_tlv, 3), Some(10));
        assert_eq!(find_tlv(p, 0x14), None);
        assert_eq!(find_tlv(p, 0x17), Some(&[1][..]));

        let f_pref = encode_nas_set_system_selection_pref(5, NAS_MODE_PREF_NR5G, Some(1));
        let (h, p) = decode_frame(&f_pref).unwrap();
        assert_eq!(h.msg_id, QMI_NAS_SET_SYSTEM_SELECTION_PREFERENCE);
        assert_eq!(find_tlv(p, 0x11), Some(&NAS_MODE_PREF_NR5G.to_le_bytes()[..]));
        assert_eq!(find_tlv(p, 0x17), Some(&[1][..]));
        assert_eq!(find_tlv(p, 0x2E), Some(&0u32.to_le_bytes()[..]));

        let f_pref_sa_dis = encode_nas_set_system_selection_pref_with_nr5g_disable(
            51,
            NAS_MODE_PREF_NR5G,
            Some(1),
            Some(1),
        );
        let (_, p) = decode_frame(&f_pref_sa_dis).unwrap();
        assert_eq!(find_tlv(p, 0x2E), Some(&1u32.to_le_bytes()[..]));

        let pref_resp = make_resp_payload(
            0,
            0,
            &[
                (0x11, &NAS_MODE_PREF_NR5G.to_le_bytes()),
                (0x16, &[1]),
                (0x2B, &2u32.to_le_bytes()),
            ],
        );
        assert_eq!(decode_nas_system_selection_pref(&pref_resp), Some(NAS_MODE_PREF_NR5G));
        let full_pref = decode_nas_system_selection_pref_full(&pref_resp).unwrap();
        assert_eq!(full_pref.mode_pref, Some(NAS_MODE_PREF_NR5G));
        assert_eq!(full_pref.net_sel_pref, Some(1));
        assert_eq!(full_pref.nr5g_disable_mode, Some(2));

        let f_plmn = encode_nas_get_plmn_name(6, 510, 10);
        assert_eq!(decode_frame(&f_plmn).unwrap().0.msg_id, QMI_NAS_GET_PLMN_NAME);

        let sys_payload = make_resp_payload(
            0,
            0,
            &[
                (0x14, &[2]),
                (0x4E, &[2, 2, 1]),
                (0x5B, &[1]),
                (0x5C, &[1]),
                (0x5D, &[0]),
                (0x5E, &0x0012_3456u32.to_le_bytes()),
            ],
        );
        let sys = decode_nas_sys_info(&sys_payload);
        assert_eq!(sys.lte_srv_status, Some(2));
        assert_eq!(sys.nr5g_srv_status, Some(2));
        assert_eq!(sys.vops_supported, Some(true));
        assert_eq!(sys.endc_available, Some(true));
        assert_eq!(sys.dcnr_restricted, Some(false));
        assert_eq!(sys.nr5g_tac, Some(0x0012_3456));

        let gsm_tlv = [(-75i8) as u8];
        let mut wcdma_tlv = [0u8; 3];
        wcdma_tlv[0] = (-82i8) as u8;
        wcdma_tlv[1..3].copy_from_slice(&(-12i16).to_le_bytes());

        let mut lte_tlv = [0u8; 6];
        lte_tlv[0] = (-68i8) as u8;
        lte_tlv[1] = (-9i8) as u8;
        lte_tlv[2..4].copy_from_slice(&(-95i16).to_le_bytes());
        lte_tlv[4..6].copy_from_slice(&(185i16).to_le_bytes());

        let mut nr_tlv = [0u8; 4];
        nr_tlv[0..2].copy_from_slice(&(-88i16).to_le_bytes());
        nr_tlv[2..4].copy_from_slice(&(210i16).to_le_bytes());
        let nr_rsrq_tlv = (-11i16).to_le_bytes();

        let payload = make_resp_payload(
            0,
            0,
            &[
                (0x12, &gsm_tlv),
                (0x13, &wcdma_tlv),
                (0x14, &lte_tlv),
                (0x17, &nr_tlv),
                (0x18, &nr_rsrq_tlv),
            ],
        );
        let sig = decode_nas_sig_info(&payload);
        assert_eq!(sig.gsm_rssi, Some(-75));
        assert_eq!(sig.wcdma_rssi, Some(-82));
        assert_eq!(sig.wcdma_ecio, Some(-12));
        assert_eq!(sig.lte_rssi, Some(-68));
        assert_eq!(sig.lte_rsrq, Some(-9));
        assert_eq!(sig.lte_rsrp, Some(-95));
        assert_eq!(sig.lte_snr, Some(185));
        assert_eq!(sig.nr5g_rsrp, Some(-88));
        assert_eq!(sig.nr5g_snr, Some(210));
        assert_eq!(sig.nr5g_rsrq, Some(-11));

        let bad_sig = make_resp_payload(0, 0, &[(0x14, &[0x01, 0x02]), (0x17, &[0x01])]);
        assert_eq!(decode_nas_sig_info(&bad_sig), SignalSample::default());
    }

    #[test]
    fn test_uim_codecs() {
        let f_ev = encode_uim_event_reg(10, 0x0000_0001);
        assert_eq!(decode_frame(&f_ev).unwrap().0.msg_id, QMI_UIM_EVENT_REG);

        let f_slots = encode_uim_get_slots_status(11);
        assert_eq!(
            decode_frame(&f_slots).unwrap().0.msg_id,
            QMI_UIM_GET_SLOTS_STATUS
        );

        let f = encode_uim_get_card_status(12);
        let (h, p) = decode_frame(&f).unwrap();
        assert_eq!(h.msg_id, QMI_UIM_GET_CARD_STATUS);
        assert!(p.is_empty());

        let f_imsi = encode_uim_read_transparent(13, 0x00, &[], UIM_EF_IMSI, &UIM_PATH_USIM, 0, 9);
        assert_eq!(
            decode_frame(&f_imsi).unwrap().0.msg_id,
            QMI_UIM_READ_TRANSPARENT
        );

        // EF_IMSI 15 digits "510022143658709" wrapped in TLV 0x11 (len_u16 + bytes)
        let ef_imsi = [0x08u8, 0x59, 0x01, 0x20, 0x12, 0x34, 0x56, 0x78, 0x90];
        let mut rd_tlv = Vec::with_capacity(2 + ef_imsi.len());
        rd_tlv.extend_from_slice(&(ef_imsi.len() as u16).to_le_bytes());
        rd_tlv.extend_from_slice(&ef_imsi);
        let imsi_payload = make_resp_payload(0, 0, &[(0x11, &rd_tlv)]);
        assert_eq!(
            decode_uim_read_transparent_imsi(&imsi_payload).as_deref(),
            Some("510022143658709")
        );

        // Card status with 1 slot + 1 application
        let card_tlv = [
            0, 0, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, // indices
            1,    // num_cards
            0x01, // card_state = Present
            0x00, 0x03, 0x0A, 0x00, // upin_state, retries, puk, error
            1,    // num_app
            0x02, 0x03, 0x00, 0x00, 0x00, 0x00, // app_type=USIM, state=Ready, perso...
            2, 0xA0, 0x00, // aid_len=2, aid
            0, 0x02, 3, 10, 0x02, 3, 10, // pins
        ];
        let payload = make_resp_payload(0, 0, &[(0x10, &card_tlv)]);
        assert_eq!(decode_uim_card_state(&payload), Some(0x01));
        let full = decode_uim_card_status(&payload).unwrap();
        assert_eq!(full.cards.len(), 1);
        assert_eq!(full.cards[0].applications.len(), 1);
        assert_eq!(full.cards[0].applications[0].app_type, 0x02);
        assert_eq!(full.cards[0].applications[0].aid, vec![0xA0, 0x00]);
    }

    #[test]
    fn test_wda_and_wds_codecs() {
        let f_wda = encode_wda_set_data_format_default(19);
        let (h, p) = decode_frame(&f_wda).unwrap();
        assert_eq!(h.msg_id, QMI_WDA_SET_DATA_FORMAT);
        assert_eq!(find_tlv(p, 0x11), Some(&2u32.to_le_bytes()[..]));
        assert_eq!(find_tlv(p, 0x12), Some(&9u32.to_le_bytes()[..]));
        assert_eq!(find_tlv(p, 0x13), Some(&9u32.to_le_bytes()[..]));
        assert_eq!(find_tlv(p, 0x15), Some(&63u32.to_le_bytes()[..]));
        assert_eq!(find_tlv(p, 0x16), Some(&64844u32.to_le_bytes()[..]));
        let ep17 = find_tlv(p, 0x17).unwrap();
        assert_eq!(read_u32_le(ep17, 0), Some(4));
        assert_eq!(read_u32_le(ep17, 4), Some(1));
        assert_eq!(find_tlv(p, 0x19), Some(&0u32.to_le_bytes()[..]));
        assert_eq!(find_tlv(p, 0x1B), Some(&32u32.to_le_bytes()[..]));
        assert_eq!(find_tlv(p, 0x1C), Some(&16384u32.to_le_bytes()[..]));

        let f_mux = encode_wds_bind_mux_port(20, 2, 1, 5);
        let (h, p) = decode_frame(&f_mux).unwrap();
        assert_eq!(h.msg_id, QMI_WDS_BIND_MUX_DATA_PORT);
        let ep = find_tlv(p, 0x10).unwrap();
        assert_eq!(read_u32_le(ep, 0), Some(2));
        assert_eq!(read_u32_le(ep, 4), Some(1));
        assert_eq!(find_tlv(p, 0x11), Some(&[5][..]));

        let f_sub = encode_wds_bind_subscription(21, 0);
        let (h, p) = decode_frame(&f_sub).unwrap();
        assert_eq!(h.msg_id, QMI_WDS_BIND_SUBSCRIPTION);
        assert_eq!(find_tlv(p, 0x01), Some(&0u32.to_le_bytes()[..]));

        let f_v6 = encode_wds_set_ip_family(22, true);
        let (_, p) = decode_frame(&f_v6).unwrap();
        assert_eq!(find_tlv(p, 0x01), Some(&[WDS_IP_FAMILY_V6][..]));

        let f_start = encode_wds_start_network_iface_full(
            24,
            "internet",
            Some(1),
            "user",
            "pass",
            WDS_IP_FAMILY_V4,
            Some(2),
        );
        let (h, p) = decode_frame(&f_start).unwrap();
        assert_eq!(h.msg_id, QMI_WDS_START_NETWORK_INTERFACE);
        assert_eq!(find_tlv(p, 0x14), Some(&b"internet"[..]));
        assert_eq!(find_tlv(p, 0x16), Some(&[1][..]));
        assert_eq!(find_tlv(p, 0x17), Some(&b"user"[..]));
        assert_eq!(find_tlv(p, 0x18), Some(&b"pass"[..]));
        assert_eq!(find_tlv(p, 0x19), Some(&[WDS_IP_FAMILY_V4][..]));
        assert_eq!(find_tlv(p, 0x31), Some(&[2][..]));

        let mut pcscf6 = [0u8; 17];
        pcscf6[0] = 1;
        pcscf6[1..3].copy_from_slice(&[0x20, 0x01]);
        pcscf6[16] = 0x55;
        let mut pcscf4 = [0u8; 5];
        pcscf4[0] = 1;
        pcscf4[1..5].copy_from_slice(&0x0A00_0055u32.to_le_bytes());
        let rt_payload = make_resp_payload(
            0,
            0,
            &[
                (0x1E, &0x0A00_0002u32.to_le_bytes()),
                (0x20, &0x0A00_0001u32.to_le_bytes()),
                (0x21, &0xFFFF_FF00u32.to_le_bytes()),
                (0x15, &0x0808_0808u32.to_le_bytes()),
                (0x22, &pcscf6),
                (0x23, &pcscf4),
                (0x29, &1500u32.to_le_bytes()),
            ],
        );
        assert_eq!(WDS_RUNTIME_SETTINGS_MASK, 0x0000_EF18);
        let rt = decode_wds_runtime_settings(&rt_payload).unwrap();
        assert_eq!(rt.ipv4_addr, Some(0x0A00_0002));
        assert_eq!(rt.ipv4_gateway, Some(0x0A00_0001));
        assert_eq!(rt.ipv4_subnet_mask, Some(0xFFFF_FF00));
        assert_eq!(rt.dns_v4_primary, Some(0x0808_0808));
        assert_eq!(rt.pcscf_v4, vec![0x0A00_0055]);
        assert_eq!(rt.pcscf_v6.len(), 1);
        assert_eq!(rt.pcscf_v6[0][15], 0x55);
        assert_eq!(rt.mtu, Some(1500));

        let ok_resp = make_resp_payload(0, 0, &[(0x01, &0x1122_3344u32.to_le_bytes())]);
        assert_eq!(decode_wds_start_resp(&ok_resp), Ok(0x1122_3344));
    }

    #[test]
    fn test_voice_and_wms_codecs() {
        let f_bind_voice = encode_voice_bind_subscription(29, 1);
        let (hv, pv) = decode_frame(&f_bind_voice).unwrap();
        assert_eq!(hv.msg_id, QMI_VOICE_BIND_SUBSCRIPTION);
        assert_eq!(find_tlv(pv, 0x01), Some(&[1u8][..]));

        let f_emerg = encode_voice_dial_emergency(30, "112");
        let (h, p) = decode_frame(&f_emerg).unwrap();
        assert_eq!(h.msg_id, QMI_VOICE_DIAL_CALL);
        assert_eq!(find_tlv(p, 0x01), Some(&b"112"[..]));
        assert_eq!(find_tlv(p, 0x10), Some(&[VOICE_CALL_TYPE_EMERGENCY][..]));
        assert_eq!(find_tlv(p, 0x14), Some(&[1][..]));

        let f_rej = encode_voice_reject_call(31, 4);
        let (h, p) = decode_frame(&f_rej).unwrap();
        assert_eq!(h.msg_id, QMI_VOICE_END_CALL);
        assert_eq!(find_tlv(p, 0x01), Some(&[4][..]));
        assert_eq!(find_tlv(p, 0x15), None);

        let f_ussd = encode_voice_orig_ussd(33, "*888#");
        let (hu, pu) = decode_frame(&f_ussd).unwrap();
        assert_eq!(hu.msg_id, QMI_VOICE_ORIG_USSD);
        assert_eq!(
            find_tlv(pu, 0x01),
            Some(&[VOICE_USSD_DCS_ASCII, 5, b'*', b'8', b'8', b'8', b'#'][..])
        );

        let f_cancel_ussd = encode_voice_cancel_ussd(34);
        let (hc, pc) = decode_frame(&f_cancel_ussd).unwrap();
        assert_eq!(hc.msg_id, QMI_VOICE_CANCEL_USSD);
        assert!(pc.is_empty());

        let mut ussd_ind = TlvBuilder::new(QMI_CTRL_IND, 0, QMI_VOICE_USSD_IND);
        ussd_ind.push_u8(0x01, 2); // QMI 2 = ACTION_REQUIRED -> Android 1 = REQUEST
        ussd_ind.push_raw(0x10, &[VOICE_USSD_DCS_ASCII, 5, b'H', b'e', b'l', b'l', b'o']);
        let ussd_frame = ussd_ind.finish();
        let (_, ussd_p) = decode_frame(&ussd_frame).unwrap();
        let decoded_ussd = decode_voice_ussd(QMI_VOICE_USSD_IND, ussd_p).unwrap();
        assert_eq!(decoded_ussd.mode_type, 1);
        assert_eq!(decoded_ussd.dcs, VOICE_USSD_DCS_ASCII);
        assert_eq!(decoded_ussd.message, "Hello");

        let mut ussd_resp = TlvBuilder::new(QMI_CTRL_RESP, 35, QMI_VOICE_ORIG_USSD);
        ussd_resp.push_raw(0x02, &[0, 0, 0, 0]);
        ussd_resp.push_raw(0x12, &[VOICE_USSD_DCS_ASCII, 4, b'P', b'u', b'l', b's']);
        let ussd_resp_frame = ussd_resp.finish();
        let (_, ussd_rp) = decode_frame(&ussd_resp_frame).unwrap();
        let decoded_orig = decode_voice_ussd(QMI_VOICE_ORIG_USSD, ussd_rp).unwrap();
        assert_eq!(decoded_orig.mode_type, 0);
        assert_eq!(decoded_orig.message, "Puls");

        let f_dtmf = encode_voice_start_cont_dtmf(32, 1, b'5');
        assert_eq!(
            decode_frame(&f_dtmf).unwrap().0.msg_id,
            QMI_VOICE_START_CONT_DTMF
        );

        let f_wms_hex = encode_wms_raw_send_hex(40, "0011000A912618").unwrap();
        let (h, p) = decode_frame(&f_wms_hex).unwrap();
        assert_eq!(h.msg_id, QMI_WMS_RAW_SEND);
        let raw_tlv = find_tlv(p, 0x01).unwrap();
        assert_eq!(raw_tlv[0], WMS_FORMAT_3GPP);
        assert_eq!(&raw_tlv[3..], &[0x00, 0x11, 0x00, 0x0A, 0x91, 0x26, 0x18]);

        let mut mt_tlv = Vec::new();
        mt_tlv.push(0x01); // ack_indicator
        mt_tlv.extend_from_slice(&0x0000_0099u32.to_le_bytes());
        mt_tlv.push(WMS_FORMAT_3GPP);
        mt_tlv.extend_from_slice(&3u16.to_le_bytes());
        mt_tlv.extend_from_slice(&[0x0A, 0xBC, 0x01]);
        let mut ind_b = TlvBuilder::new(QMI_CTRL_IND, 0, QMI_WMS_EVENT_REPORT_IND);
        ind_b.push_raw(0x11, &mt_tlv);
        let ind_frame = ind_b.finish();
        let (_, ind_payload) = decode_frame(&ind_frame).unwrap();
        let mt = decode_wms_event_report_ind(ind_payload).unwrap();
        assert_eq!(mt.transaction_id, 0x99);
        assert_eq!(mt.pdu_hex, "000ABC01");

        let f_ack = encode_wms_send_ack(41, 0x0000_0042, true);
        let (ha, pa) = decode_frame(&f_ack).unwrap();
        assert_eq!(ha.msg_id, QMI_WMS_SEND_ACK);
        let ack_tlv = find_tlv(pa, 0x01).unwrap();
        assert_eq!(ack_tlv.len(), 6);
        assert_eq!(read_u32_le(ack_tlv, 0), Some(0x0000_0042));
        assert_eq!(ack_tlv[4], WMS_DOMAIN_GW);
        assert_eq!(ack_tlv[5], 1);
        assert_eq!(find_tlv(pa, 0x10), None);
        assert_eq!(find_tlv(pa, 0x11), None);

        let f_bind = encode_wms_bind_subscription(42, 1);
        let (hb, pb) = decode_frame(&f_bind).unwrap();
        assert_eq!(hb.msg_id, 0x004C);
        assert_eq!(find_tlv(pb, 0x01), Some(&[1u8][..]));

        let f_pri = encode_wms_set_primary_client(43, true);
        let (hp, pp) = decode_frame(&f_pri).unwrap();
        assert_eq!(hp.msg_id, 0x0045);
        assert_eq!(find_tlv(pp, 0x01), Some(&[1u8][..]));

        let f_get_smsc = encode_wms_get_smsc_address(44);
        assert_eq!(
            decode_frame(&f_get_smsc).unwrap().0.msg_id,
            QMI_WMS_GET_SMSC_ADDRESS
        );
        // Binary-verified TLV 0x01: fixed 3-byte ASCII type ("145") + u8 digits_len + digits
        let smsc_tlv = b"145\x0E+6281100000000";
        let smsc_resp = make_resp_payload(0, 0, &[(0x01, smsc_tlv)]);
        let smsc = decode_wms_get_smsc_address(&smsc_resp).unwrap();
        assert_eq!(smsc.addr_type, "145");
        assert_eq!(smsc.digits, "+6281100000000");

        let f_set_smsc = encode_wms_set_smsc_address(45, "145", "+6281100000000");
        let (hs, ps) = decode_frame(&f_set_smsc).unwrap();
        assert_eq!(hs.msg_id, QMI_WMS_SET_SMSC_ADDRESS);
        assert_eq!(find_tlv(ps, 0x01), Some(&b"+6281100000000"[..]));
        assert_eq!(find_tlv(ps, 0x10), Some(&b"145"[..]));
    }

    #[test]
    fn test_dms_extended_codecs() {
        assert_eq!(DMS_OP_MODE_OFFLINE, 0x03);
        assert_eq!(DMS_OP_MODE_RESETTING, 0x04);
        assert_eq!(DMS_OP_MODE_PERSISTENT_LOW_POWER, 0x06);
        assert_eq!(DMS_OP_MODE_MODE_ONLY_LOW_POWER, 0x07);

        let f_dev_ind = encode_dms_set_device_state_ind_reg(100, true);
        let (h, p) = decode_frame(&f_dev_ind).unwrap();
        assert_eq!(h.msg_id, QMI_DMS_SET_DEVICE_STATE_IND_REG);
        assert_eq!(find_tlv(p, 0x10), Some(&[1u8][..]));

        let long_ver = "A".repeat(80);
        let f_ap_ver = encode_dms_set_ap_version(101, &long_ver);
        let (h, p) = decode_frame(&f_ap_ver).unwrap();
        assert_eq!(h.msg_id, QMI_DMS_SET_AP_VERSION);
        assert_eq!(find_tlv(p, 0x11).unwrap().len(), 60);

        let f_sw_ver = encode_dms_set_ap_sw_version(102, &long_ver);
        let (h, p) = decode_frame(&f_sw_ver).unwrap();
        assert_eq!(h.msg_id, QMI_DMS_SET_AP_SW_VERSION);
        assert_eq!(find_tlv(p, 0x01).unwrap().len(), 32);

        let f_dev_st = encode_dms_get_device_state(103);
        let (h, p) = decode_frame(&f_dev_st).unwrap();
        assert_eq!(h.msg_id, QMI_DMS_GET_DEVICE_STATE);
        assert!(p.is_empty());

        let dev_st_resp = make_resp_payload(
            0,
            0,
            &[
                (0x10, &2u32.to_le_bytes()),
                (0x11, &0x0000_0005u32.to_le_bytes()),
            ],
        );
        assert_eq!(
            decode_dms_get_device_state(&dev_st_resp),
            Some((Some(2), Some(5)))
        );

        let fail_resp = make_resp_payload(1, 0x003C, &[(0x10, &0x0000_0012u32.to_le_bytes())]);
        assert_eq!(
            decode_dms_set_operating_mode_fail_reason(&fail_resp),
            Some(0x12)
        );

        // DMS_EVENT_REPORT_IND (0x0001): TLV 0x13 is activation_state, TLV 0x14 is operating_mode.
        let mut ind_b = TlvBuilder::new(QMI_CTRL_IND, 0, QMI_DMS_EVENT_REPORT_IND);
        ind_b.push_u8(0x13, DMS_OP_MODE_LOW_POWER);
        ind_b.push_u8(0x14, DMS_OP_MODE_ONLINE);
        let ind_frame = ind_b.finish();
        let (_, ind_payload) = decode_frame(&ind_frame).unwrap();
        assert_eq!(decode_dms_event_report_ind(ind_payload), Some(DMS_OP_MODE_ONLINE));

        let mut ind_only_13 = TlvBuilder::new(QMI_CTRL_IND, 0, QMI_DMS_EVENT_REPORT_IND);
        ind_only_13.push_u8(0x13, DMS_OP_MODE_LOW_POWER);
        let f13 = ind_only_13.finish();
        let (_, p13) = decode_frame(&f13).unwrap();
        assert_eq!(decode_dms_event_report_ind(p13), None);
    }

    #[test]
    fn test_uim_extended_codecs_and_slots_status_tlvs() {
        let f_pd = encode_uim_power_down(200, 1);
        let (h, p) = decode_frame(&f_pd).unwrap();
        assert_eq!(h.msg_id, QMI_UIM_POWER_DOWN);
        assert_eq!(find_tlv(p, 0x01), Some(&[1u8][..]));

        let f_pu = encode_uim_power_up(201, 2, Some(true), Some(1));
        let (h, p) = decode_frame(&f_pu).unwrap();
        assert_eq!(h.msg_id, QMI_UIM_POWER_UP);
        assert_eq!(find_tlv(p, 0x01), Some(&[2u8][..]));
        assert_eq!(find_tlv(p, 0x10), Some(&[1u8][..]));
        assert_eq!(find_tlv(p, 0x11), Some(&1u32.to_le_bytes()[..]));

        let aid = [0xA0, 0x00, 0x00, 0x00, 0x87];
        let f_act = encode_uim_change_provisioning_session(202, 0x00, true, Some(1), &aid);
        let (h, p) = decode_frame(&f_act).unwrap();
        assert_eq!(h.msg_id, QMI_UIM_CHANGE_PROVISIONING_SESSION);
        assert_eq!(find_tlv(p, 0x01), Some(&[0x00, 0x01][..]));
        assert_eq!(
            find_tlv(p, 0x10),
            Some(&[1, 5, 0xA0, 0x00, 0x00, 0x00, 0x87][..])
        );

        let f_deact = encode_uim_change_provisioning_session(203, 0x02, false, Some(2), &aid);
        let (_, p) = decode_frame(&f_deact).unwrap();
        assert_eq!(find_tlv(p, 0x01), Some(&[0x02, 0x00][..]));
        assert_eq!(find_tlv(p, 0x10), None);

        let f_sw = encode_uim_switch_slot_ext(204, &[2, 1], Some(&[0, 1]));
        let (h, p) = decode_frame(&f_sw).unwrap();
        assert_eq!(h.msg_id, QMI_UIM_SWITCH_SLOT_EXT);
        let t01 = find_tlv(p, 0x01).unwrap();
        assert_eq!(t01[0], 2);
        assert_eq!(read_u32_le(t01, 1), Some(2));
        assert_eq!(read_u32_le(t01, 5), Some(1));
        assert_eq!(find_tlv(p, 0x10), Some(&[2, 0, 1][..]));

        // Extended UIM_SLOTS_STATUS_IND (0x0048) with TLV 0x10..0x14 (no TLV 0x02 result).
        let mut t10 = vec![1u8];
        t10.extend_from_slice(&2u32.to_le_bytes()); // PRESENT
        t10.extend_from_slice(&1u32.to_le_bytes()); // ACTIVE
        t10.push(1); // logical 1
        t10.push(2);
        t10.extend_from_slice(&[0x98, 0x26]);

        let mut t11 = vec![1u8];
        t11.extend_from_slice(&2u32.to_le_bytes()); // UICC
        t11.push(3); // num_app
        t11.push(2); // atr_len
        t11.extend_from_slice(&[0x3B, 0x9F]);
        t11.push(1); // is_euicc = true

        let mut t12 = vec![1u8];
        t12.push(3); // eid_len
        t12.extend_from_slice(&[0x89, 0x04, 0x90]);

        let t13 = vec![1u8, 2, 0]; // physical_card_state=PRESENT, err_reason=0

        let mut t14 = vec![1u8];
        t14.push(1); // is_mep = true
        t14.extend_from_slice(&2u32.to_le_bytes()); // mep_mode = 2
        t14.push(2); // max_ports = 2
        t14.push(1); // ports_len = 1
        t14.extend_from_slice(&1u32.to_le_bytes()); // port_status = ACTIVE
        t14.push(1); // logical_slot = 1
        t14.push(2); // iccid_len = 2
        t14.extend_from_slice(&[0x12, 0x34]);

        let mut ind_b = TlvBuilder::new(QMI_CTRL_IND, 0, QMI_UIM_SLOTS_STATUS_IND);
        ind_b.push_raw(0x10, &t10);
        ind_b.push_raw(0x11, &t11);
        ind_b.push_raw(0x12, &t12);
        ind_b.push_raw(0x13, &t13);
        ind_b.push_raw(0x14, &t14);
        let ind_slots_frame = ind_b.finish();
        let (_, payload) = decode_frame(&ind_slots_frame).unwrap();

        let slots = decode_uim_slots_status(payload).unwrap();
        assert_eq!(slots.len(), 1);
        assert_eq!(slots[0].card_protocol, Some(2));
        assert_eq!(slots[0].num_app, Some(3));
        assert_eq!(slots[0].atr, vec![0x3B, 0x9F]);
        assert!(slots[0].is_euicc);
        assert_eq!(slots[0].eid, vec![0x89, 0x04, 0x90]);
        assert_eq!(slots[0].physical_card_state, Some(2));
        assert_eq!(slots[0].err_reason, Some(0));
        assert!(slots[0].is_mep);
        assert_eq!(slots[0].mep_mode, Some(2));
        assert_eq!(slots[0].max_ports, Some(2));
        assert_eq!(slots[0].ports.len(), 1);
        assert_eq!(slots[0].ports[0].port_status, 1);
        assert_eq!(slots[0].ports[0].logical_slot, 1);
        assert_eq!(slots[0].ports[0].iccid, vec![0x12, 0x34]);
    }

    #[test]
    fn test_sm8735_wda_codecs() {
        let f_cap = encode_wda_set_capability(300, 4, 1, true, false);
        let (h, p) = decode_frame(&f_cap).unwrap();
        assert_eq!(h.msg_id, QMI_WDA_SET_CAPABILITY);
        let ep = find_tlv(p, 0x01).unwrap();
        assert_eq!(ep.len(), 8);
        assert_eq!(read_u32_le(ep, 0), Some(4));
        assert_eq!(read_u32_le(ep, 4), Some(1));
        assert_eq!(find_tlv(p, 0x10), Some(&1u32.to_le_bytes()[..]));
        assert_eq!(find_tlv(p, 0x12), Some(&[0u8][..]));

        let f_cap_ll = encode_wda_set_capability_ll(303, 4, 5, true);
        let (h_ll, p_ll) = decode_frame(&f_cap_ll).unwrap();
        assert_eq!(h_ll.msg_id, QMI_WDA_SET_CAPABILITY);
        let ep_ll = find_tlv(p_ll, 0x01).unwrap();
        assert_eq!(ep_ll.len(), 8);
        assert_eq!(read_u32_le(ep_ll, 0), Some(4));
        assert_eq!(read_u32_le(ep_ll, 4), Some(5));
        assert_eq!(find_tlv(p_ll, 0x10), None);
        assert_eq!(find_tlv(p_ll, 0x11), Some(&[1u8][..]));
        assert_eq!(find_tlv(p_ll, 0x12), None);

        let f_df = encode_wda_set_data_format_full(301, 4, 1, 9, 9, 63, 64844, 32, 16384, true);
        let (h, p) = decode_frame(&f_df).unwrap();
        assert_eq!(h.msg_id, QMI_WDA_SET_DATA_FORMAT);
        assert_eq!(find_tlv(p, 0x11), Some(&2u32.to_le_bytes()[..]));
        assert_eq!(find_tlv(p, 0x12), Some(&9u32.to_le_bytes()[..]));
        assert_eq!(find_tlv(p, 0x13), Some(&9u32.to_le_bytes()[..]));
        assert_eq!(find_tlv(p, 0x15), Some(&63u32.to_le_bytes()[..]));
        assert_eq!(find_tlv(p, 0x16), Some(&64844u32.to_le_bytes()[..]));
        let ep17 = find_tlv(p, 0x17).unwrap();
        assert_eq!(read_u32_le(ep17, 0), Some(4));
        assert_eq!(read_u32_le(ep17, 4), Some(1));
        assert_eq!(find_tlv(p, 0x19), None); // must omit TLV 0x19
        assert_eq!(find_tlv(p, 0x1A), Some(&[1u8][..]));
        assert_eq!(find_tlv(p, 0x1B), Some(&32u32.to_le_bytes()[..]));
        assert_eq!(find_tlv(p, 0x1C), Some(&16384u32.to_le_bytes()[..]));
        assert_eq!(find_tlv(p, 0x1D), Some(&[1u8, 1u8][..]));

        let f_df_no_coal =
            encode_wda_set_data_format_full(302, 4, 1, 9, 9, 32, 32768, 16, 8192, false);
        let (_, p_nc) = decode_frame(&f_df_no_coal).unwrap();
        assert_eq!(find_tlv(p_nc, 0x1D), None);
        assert_eq!(find_tlv(p_nc, 0x19), None);

        let df_resp = make_resp_payload(
            0,
            0,
            &[
                (0x11, &2u32.to_le_bytes()),
                (0x12, &9u32.to_le_bytes()),
                (0x13, &9u32.to_le_bytes()),
                (0x15, &63u32.to_le_bytes()),
                (0x16, &64844u32.to_le_bytes()),
                (0x1A, &[1u8]),
                (0x1B, &32u32.to_le_bytes()),
                (0x1C, &16384u32.to_le_bytes()),
                (0x1D, &[1u8, 1u8]),
            ],
        );
        let neg = decode_wda_set_data_format_resp(&df_resp).unwrap();
        assert_eq!(neg.link_protocol, Some(2));
        assert_eq!(neg.ul_agg_proto, Some(9));
        assert_eq!(neg.dl_agg_proto, Some(9));
        assert_eq!(neg.dl_max_datagrams, Some(63));
        assert_eq!(neg.dl_max_size, Some(64844));
        assert_eq!(neg.ul_max_datagrams, Some(32));
        assert_eq!(neg.ul_max_size, Some(16384));
        assert_eq!(neg.flow_control, Some(1));
        assert!(neg.coalescing_valid);

        let df_err = make_resp_payload(1, 0x001A, &[]);
        assert_eq!(decode_wda_set_data_format_resp(&df_err), None);

        let f_qmap = encode_wda_set_qmap_settings(303, 4, 1, true);
        let (h, p) = decode_frame(&f_qmap).unwrap();
        assert_eq!(h.msg_id, QMI_WDA_SET_QMAP_SETTINGS);
        let ep11 = find_tlv(p, 0x11).unwrap();
        assert_eq!(read_u32_le(ep11, 0), Some(4));
        assert_eq!(read_u32_le(ep11, 4), Some(1));
        assert_eq!(find_tlv(p, 0x12), Some(&[1u8][..]));
    }

    #[test]
    fn test_sm8735_wds_codecs() {
        let f_call = encode_wds_indication_register_call(310);
        let (h, p) = decode_frame(&f_call).unwrap();
        assert_eq!(h.msg_id, QMI_WDS_INDICATION_REGISTER);
        assert_eq!(find_tlv(p, 0x12), Some(&[1u8][..]));
        assert_eq!(find_tlv(p, 0x15), Some(&[1u8][..]));
        assert_eq!(find_tlv(p, 0x38), Some(&[1u8][..]));

        let f_ctrl = encode_wds_indication_register_ctrl(311, true);
        let (h, p) = decode_frame(&f_ctrl).unwrap();
        assert_eq!(h.msg_id, QMI_WDS_INDICATION_REGISTER);
        assert_eq!(find_tlv(p, 0x26), Some(&[1u8][..]));
        assert_eq!(find_tlv(p, 0x27), Some(&[1u8][..]));
        assert_eq!(find_tlv(p, 0x37), Some(&[1u8][..]));
        assert_eq!(find_tlv(p, 0x43), Some(&[1u8][..]));

        let f_evt = encode_wds_set_event_report(312, true);
        let (h, p) = decode_frame(&f_evt).unwrap();
        assert_eq!(h.msg_id, QMI_WDS_SET_EVENT_REPORT);
        assert_eq!(find_tlv(p, 0x13), Some(&[1u8][..]));
        assert_eq!(find_tlv(p, 0x12), None);
        assert_eq!(find_tlv(p, 0x18), None);

        let f_evt_off = encode_wds_set_event_report(312, false);
        let (_, p_off) = decode_frame(&f_evt_off).unwrap();
        assert_eq!(find_tlv(p_off, 0x13), Some(&[0u8][..]));

        let mut dorm_ind = TlvBuilder::new(QMI_CTRL_IND, 0, QMI_WDS_EVENT_REPORT_IND);
        dorm_ind.push_u8(0x18, 1);
        let dorm_frame = dorm_ind.finish();
        assert_eq!(decode_wds_event_report_dormancy(&dorm_frame[7..]), Some(1));

        let mut dorm_sec = TlvBuilder::new(QMI_CTRL_IND, 0, QMI_WDS_EVENT_REPORT_IND);
        dorm_sec.push_u8(0x2E, 2);
        let dorm_sec_frame = dorm_sec.finish();
        assert_eq!(decode_wds_event_report_dormancy(&dorm_sec_frame[7..]), Some(2));

        let f_get_dorm = encode_wds_get_dormancy_status(314);
        let (h_gd, p_gd) = decode_frame(&f_get_dorm).unwrap();
        assert_eq!(h_gd.msg_id, QMI_WDS_GET_DORMANCY_STATUS);
        assert!(p_gd.is_empty());

        let mut dorm_resp = TlvBuilder::new(QMI_CTRL_RESP, 314, QMI_WDS_GET_DORMANCY_STATUS);
        dorm_resp.push_raw(0x02, &[0, 0, 0, 0]);
        dorm_resp.push_u8(0x01, 2);
        let dorm_resp_frame = dorm_resp.finish();
        assert_eq!(decode_wds_get_dormancy_status(&dorm_resp_frame[7..]), Some(2));

        let f_dsd = encode_dsd_notify_data_settings(315, Some(true), Some(false));
        let (h_dsd, p_dsd) = decode_frame(&f_dsd).unwrap();
        assert_eq!(h_dsd.msg_id, QMI_DSD_NOTIFY_DATA_SETTINGS);
        assert_eq!(find_tlv(p_dsd, 0x10), Some(&[1u8][..]));
        assert_eq!(find_tlv(p_dsd, 0x11), Some(&[0u8][..]));

        let mut pkt_ind = TlvBuilder::new(QMI_CTRL_IND, 0, QMI_WDS_PKT_SRVC_STATUS_IND);
        pkt_ind.push_raw(0x01, &[1u8, 0u8]);
        pkt_ind.push_u16(0x10, 0x0002);
        pkt_ind.push_raw(0x11, &[0x06, 0x00, 0x21, 0x00]);
        pkt_ind.push_u8(0x12, WDS_IP_FAMILY_V6);
        let pkt_frame = pkt_ind.finish();
        let (_, pkt_p) = decode_frame(&pkt_frame).unwrap();
        let decoded_pkt = decode_wds_pkt_srvc_status_ind(pkt_p).unwrap();
        assert_eq!(decoded_pkt.status, 1);
        assert_eq!(decoded_pkt.reconfig_required, 0);
        assert_eq!(decoded_pkt.call_end_reason, Some(0x0002));
        assert_eq!(decoded_pkt.verbose_call_end_reason, Some((6, 33)));
        assert_eq!(decoded_pkt.ip_family, Some(WDS_IP_FAMILY_V6));

        let mut ip_ind = TlvBuilder::new(QMI_CTRL_IND, 0, QMI_WDS_EXTENDED_IP_CONFIG_IND);
        ip_ind.push_u32(0x10, 0x0000_0005);
        ip_ind.push_u32(0x11, 0x0000_000A);
        let ip_frame = ip_ind.finish();
        let (_, ip_p) = decode_frame(&ip_frame).unwrap();
        let decoded_ip = decode_wds_extended_ip_config_ind(ip_p).unwrap();
        assert_eq!(decoded_ip.changed_ip_config, Some(0x0000_0005));
        assert_eq!(decoded_ip.extended_mask, Some(0x0000_000A));
        assert_eq!(decode_wds_extended_ip_config_ind(&[]), None);

        let f_eph = encode_wds_create_profile_ephemeral(
            313,
            "internet",
            3,
            3,
            2,
            "u1",
            "p1",
            0x0000_0000_0000_0011,
        );
        let (h, p) = decode_frame(&f_eph).unwrap();
        assert_eq!(h.msg_id, QMI_WDS_CREATE_PROFILE_SETTINGS);
        assert_eq!(find_tlv(p, 0x01), Some(&[0u8][..]));
        assert_eq!(find_tlv(p, 0x11), Some(&[3u8][..]));
        assert_eq!(find_tlv(p, 0x14), Some(&b"internet"[..]));
        assert_eq!(find_tlv(p, 0x1D), Some(&[2u8][..]));
        assert_eq!(find_tlv(p, 0x1B), Some(&b"u1"[..]));
        assert_eq!(find_tlv(p, 0x1C), Some(&b"p1"[..]));
        assert_eq!(find_tlv(p, 0x41), Some(&3u32.to_le_bytes()[..]));
        assert_eq!(find_tlv(p, 0x42), Some(&3u32.to_le_bytes()[..]));
        assert_eq!(find_tlv(p, 0x8F), Some(&[0u8][..])); // is_persistent = false
        assert_eq!(
            find_tlv(p, 0xDD),
            Some(&0x0000_0000_0000_0011u64.to_le_bytes()[..])
        );

        let create_resp = make_resp_payload(0, 0, &[(0x01, &[0u8, 7u8])]);
        assert_eq!(
            decode_wds_create_profile_resp(&create_resp),
            Some(WdsProfileId {
                profile_type: 0,
                profile_index: 7,
            })
        );

        let f_del = encode_wds_delete_profile(314, 7);
        let (h, p) = decode_frame(&f_del).unwrap();
        assert_eq!(h.msg_id, QMI_WDS_DELETE_PROFILE);
        assert_eq!(find_tlv(p, 0x01), Some(&[0u8, 7u8][..]));

        let f_def = encode_wds_get_default_profile_num(315);
        let (h, p) = decode_frame(&f_def).unwrap();
        assert_eq!(h.msg_id, QMI_WDS_GET_DEFAULT_PROFILE_NUM);
        assert_eq!(find_tlv(p, 0x01), Some(&[0u8, 0u8][..]));
        let def_resp = make_resp_payload(0, 0, &[(0x01, &[1u8])]);
        assert_eq!(decode_wds_get_default_profile_num_resp(&def_resp), Some(1));

        // Verify start_network_iface_full omits 0x16/0x17/0x18 when auth_pref is None or Some(0)
        let f_no_auth = encode_wds_start_network_iface_full(
            316,
            "internet",
            Some(0),
            "stale_user",
            "stale_pass",
            WDS_IP_FAMILY_V4,
            None,
        );
        let (_, p_na) = decode_frame(&f_no_auth).unwrap();
        assert_eq!(find_tlv(p_na, 0x16), None);
        assert_eq!(find_tlv(p_na, 0x17), None);
        assert_eq!(find_tlv(p_na, 0x18), None);

        // Verify modify_profile_settings explicitly sends empty string TLVs when clearing fields
        let f_mod_clear =
            encode_wds_modify_profile_settings(317, 1, "", 3, None, "stale_u", "stale_p");
        let (_, p_mc) = decode_frame(&f_mod_clear).unwrap();
        assert_eq!(find_tlv(p_mc, 0x14), Some(&b""[..]));
        assert_eq!(find_tlv(p_mc, 0x1D), Some(&[0u8][..]));
        assert_eq!(find_tlv(p_mc, 0x1B), Some(&b""[..]));
        assert_eq!(find_tlv(p_mc, 0x1C), Some(&b""[..]));
    }

    #[test]
    fn test_sm8735_dsd_codecs() {
        assert_eq!(QMI_SVC_DSD, 0x2A);

        let f_bind = encode_dsd_bind_subscription(320, 0);
        let (h, p) = decode_frame(&f_bind).unwrap();
        assert_eq!(h.msg_id, QMI_DSD_BIND_SUBSCRIPTION);
        assert_eq!(find_tlv(p, 0x01), Some(&1u32.to_le_bytes()[..]));

        let f_bind1 = encode_dsd_bind_subscription(321, 1);
        let (_, p1) = decode_frame(&f_bind1).unwrap();
        assert_eq!(find_tlv(p1, 0x01), Some(&2u32.to_le_bytes()[..]));

        let f_ind = encode_dsd_indication_register(322);
        let (h, p) = decode_frame(&f_ind).unwrap();
        assert_eq!(h.msg_id, QMI_DSD_INDICATION_REGISTER);
        assert_eq!(find_tlv(p, 0x18), Some(&[1u8][..]));

        let f_sw_perm = encode_dsd_switch_dds(323, 1, true);
        let (h, p) = decode_frame(&f_sw_perm).unwrap();
        assert_eq!(h.msg_id, QMI_DSD_SWITCH_DDS);
        assert_eq!(find_tlv(p, 0x01), Some(&2u32.to_le_bytes()[..]));
        assert_eq!(find_tlv(p, 0x10), Some(&0u32.to_le_bytes()[..]));

        let f_sw_temp = encode_dsd_switch_dds(324, 0, false);
        let (_, p) = decode_frame(&f_sw_temp).unwrap();
        assert_eq!(find_tlv(p, 0x01), Some(&1u32.to_le_bytes()[..]));
        assert_eq!(find_tlv(p, 0x10), Some(&1u32.to_le_bytes()[..]));

        let f_get = encode_dsd_get_current_dds(325);
        let (h, p) = decode_frame(&f_get).unwrap();
        assert_eq!(h.msg_id, QMI_DSD_GET_CURRENT_DDS);
        assert!(p.is_empty());

        let dds0 = make_resp_payload(0, 0, &[(0x10, &1u32.to_le_bytes())]);
        assert_eq!(decode_dsd_current_dds_resp(&dds0), Some(0));
        let dds1 = make_resp_payload(0, 0, &[(0x10, &2u32.to_le_bytes())]);
        assert_eq!(decode_dsd_current_dds_resp(&dds1), Some(1));
        let dds_bad = make_resp_payload(0, 0, &[(0x10, &99u32.to_le_bytes())]);
        assert_eq!(decode_dsd_current_dds_resp(&dds_bad), None);
    }

    #[test]
    fn test_sm8735_wms_and_nas_codecs() {
        // WMS_RAW_SEND response with 3-byte TLV 0x12 (u16 LE rp_cause + u8 tp_cause)
        let raw_send_resp = make_resp_payload(
            1,
            0x004A,
            &[
                (0x01, &0x002Au16.to_le_bytes()),
                (0x10, &0x0015u16.to_le_bytes()),
                (0x11, &[2u8]),
                (0x12, &[0x29u8, 0x00u8, 0xD3u8]),
                (0x13, &[1u8]),
                (0x14, &[0x04u8]),
            ],
        );
        let parsed = decode_wms_raw_send_resp(&raw_send_resp);
        assert_eq!(parsed.qmi_result, Some((1, 0x004A)));
        assert_eq!(parsed.msg_id, Some(0x002A));
        assert_eq!(parsed.cause_code, Some(0x0015));
        assert_eq!(parsed.error_class, Some(2));
        assert_eq!(parsed.rp_cause, Some(0x0029));
        assert_eq!(parsed.tp_cause, Some(0xD3));
        assert_eq!(parsed.delivery_failure_type, Some(1));
        assert_eq!(parsed.delivery_failure_cause, Some(0x04));

        // WMS_SEND_ACK failure on 3GPP: TLV 0x11 = [rp_cause, tp_cause], TLV 0x12 = sms_on_ims
        let f_nack = encode_wms_send_ack_full(
            330,
            0x1234_5678,
            WMS_DOMAIN_GW,
            false,
            Some((0x16, 0xD3)),
            Some(true),
        );
        let (h, p) = decode_frame(&f_nack).unwrap();
        assert_eq!(h.msg_id, QMI_WMS_SEND_ACK);
        let t01 = find_tlv(p, 0x01).unwrap();
        assert_eq!(read_u32_le(t01, 0), Some(0x1234_5678));
        assert_eq!(t01[4], WMS_DOMAIN_GW);
        assert_eq!(t01[5], 0);
        assert_eq!(find_tlv(p, 0x10), None);
        assert_eq!(find_tlv(p, 0x11), Some(&[0x16u8, 0xD3u8][..]));
        assert_eq!(find_tlv(p, 0x12), Some(&[1u8][..]));

        // WMS_SEND_ACK success must omit TLV 0x11 even if failure_3gpp was passed
        let f_ok = encode_wms_send_ack_full(
            331,
            0x0000_0007,
            WMS_DOMAIN_GW,
            true,
            Some((0x16, 0xD3)),
            Some(false),
        );
        let (_, p_ok) = decode_frame(&f_ok).unwrap();
        assert_eq!(find_tlv(p_ok, 0x10), None);
        assert_eq!(find_tlv(p_ok, 0x11), None);
        assert_eq!(find_tlv(p_ok, 0x12), Some(&[0u8][..]));

        // WMS_SET_SMSC_ADDRESS with empty addr_type omits TLV 0x10
        let f_smsc_no_type = encode_wms_set_smsc_address(332, "", "+6281100000000");
        let (_, p_st) = decode_frame(&f_smsc_no_type).unwrap();
        assert_eq!(find_tlv(p_st, 0x01), Some(&b"+6281100000000"[..]));
        assert_eq!(find_tlv(p_st, 0x10), None);

        // NAS_INDICATION_REGISTER filter mask
        let f_nas_sig = encode_nas_indication_register_filter(340, 0x01);
        let (h, p) = decode_frame(&f_nas_sig).unwrap();
        assert_eq!(h.msg_id, QMI_NAS_INDICATION_REGISTER);
        assert_eq!(find_tlv(p, 0x18), Some(&[1u8][..]));
        assert_eq!(find_tlv(p, 0x13), Some(&[0u8][..]));
        assert_eq!(find_tlv(p, 0x20), Some(&[0u8][..]));
        assert_eq!(find_tlv(p, 0x28), Some(&[0u8][..]));

        let f_nas_all = encode_nas_indication_register_filter(341, 0x13);
        let (_, p_all) = decode_frame(&f_nas_all).unwrap();
        assert_eq!(find_tlv(p_all, 0x18), Some(&[1u8][..]));
        assert_eq!(find_tlv(p_all, 0x13), Some(&[1u8][..]));
        assert_eq!(find_tlv(p_all, 0x20), Some(&[1u8][..]));
        assert_eq!(find_tlv(p_all, 0x28), Some(&[1u8][..]));
    }

    #[test]
    fn test_wds_channel_rate_and_dsd_system_status_codecs() {
        // WDS_GET_CURRENT_CHANNEL_RATE (0x0023) REQ + 32-bit TLV 0x01 RESP
        let req_rate = encode_wds_get_current_channel_rate(401);
        let (h, p) = decode_frame(&req_rate).unwrap();
        assert_eq!(h.msg_id, QMI_WDS_GET_CURRENT_CHANNEL_RATE);
        assert!(p.is_empty());

        let mut b = TlvBuilder::with_capacity(QMI_CTRL_RESP, 401, QMI_WDS_GET_CURRENT_CHANNEL_RATE, 32);
        b.push_raw(0x02, &[0, 0, 0, 0]);
        let mut t01 = [0u8; 16];
        t01[0..4].copy_from_slice(&50_000_000u32.to_le_bytes()); // 50 Mbps cur_tx
        t01[4..8].copy_from_slice(&350_000_000u32.to_le_bytes()); // 350 Mbps cur_rx
        t01[8..12].copy_from_slice(&100_000_000u32.to_le_bytes());
        t01[12..16].copy_from_slice(&600_000_000u32.to_le_bytes());
        b.push_raw(0x01, &t01);
        let resp32 = b.finish();
        let (_, p32) = decode_frame(&resp32).unwrap();
        let rate32 = decode_wds_current_channel_rate(p32).unwrap();
        assert_eq!(rate32.dl_kbps(), 600_000);
        assert_eq!(rate32.ul_kbps(), 100_000);

        // 64-bit TLV 0x10 (>4.29 Gbps 5G) overrides TLV 0x01; falls back to current when max==0
        let mut b64 = TlvBuilder::with_capacity(QMI_CTRL_RESP, 402, QMI_WDS_GET_CURRENT_CHANNEL_RATE, 64);
        b64.push_raw(0x02, &[0, 0, 0, 0]);
        b64.push_raw(0x01, &t01);
        let mut t10 = [0u8; 36];
        t10[4..12].copy_from_slice(&1_200_000_000u64.to_le_bytes()); // 1.2 Gbps cur_tx
        t10[12..20].copy_from_slice(&5_400_000_000u64.to_le_bytes()); // 5.4 Gbps cur_rx
        t10[20..28].copy_from_slice(&1_500_000_000u64.to_le_bytes()); // 1.5 Gbps max_tx
        t10[28..36].copy_from_slice(&6_000_000_000u64.to_le_bytes()); // 6.0 Gbps max_rx
        b64.push_raw(0x10, &t10);
        let resp64 = b64.finish();
        let (_, p64) = decode_frame(&resp64).unwrap();
        let rate64 = decode_wds_current_channel_rate(p64).unwrap();
        assert_eq!(rate64.dl_kbps(), 6_000_000);
        assert_eq!(rate64.ul_kbps(), 1_500_000);

        // DSD_SYSTEM_STATUS_CHANGE (0x0025): TLV 0x10 + TLV 0x13
        let req_chg = encode_dsd_system_status_change(403, true, true);
        let (h_chg, p_chg) = decode_frame(&req_chg).unwrap();
        assert_eq!(h_chg.msg_id, QMI_DSD_SYSTEM_STATUS_CHANGE);
        assert_eq!(find_tlv(p_chg, 0x10), Some(&[1u8][..]));
        assert_eq!(find_tlv(p_chg, 0x13), Some(&[1u8][..]));

        // DSD_SYSTEM_STATUS_IND (0x0026): LTE CA (1<<16) + 5G NSA (1<<43)
        let mut avail = Vec::new();
        avail.push(2u8);
        avail.extend_from_slice(&DSD_TECH_3GPP.to_le_bytes());
        avail.extend_from_slice(&DSD_RAT_LTE.to_le_bytes());
        avail.extend_from_slice(&DSD_SO_MASK_LTE_CA_DL.to_le_bytes());
        avail.extend_from_slice(&DSD_TECH_3GPP.to_le_bytes());
        avail.extend_from_slice(&DSD_RAT_5G.to_le_bytes());
        avail.extend_from_slice(&(DSD_SO_MASK_5G_NSA | DSD_SO_MASK_5G_MMWAVE).to_le_bytes());
        let mut b_dsd = TlvBuilder::with_capacity(QMI_CTRL_IND, 404, QMI_DSD_SYSTEM_STATUS_IND, 48);
        b_dsd.push_raw(0x10, &avail);
        let ind_dsd = b_dsd.finish();
        let (_, p_dsd) = decode_frame(&ind_dsd).unwrap();
        let st = decode_dsd_system_status(p_dsd).unwrap();
        assert!(st.has_lte_ca());
        assert!(st.has_nr_nsa());
        assert!(st.has_nr_mmwave());
        assert!(!st.has_nr_sa());
    }
}
