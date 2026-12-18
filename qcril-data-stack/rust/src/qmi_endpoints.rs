//! QMI Data Service Endpoint Registry and Wire TLV Codec.
//!
//! Provides a `#![no_std]`-compatible (with `alloc`), zero-copy, little-endian
//! unaligned-safe QMI TLV encoder/decoder and the Ghidra-verified service
//! endpoint registry for `libqcrilDataModule.so` (WDS, DSD, OTT, PDC).

use alloc::vec::Vec;
use core::fmt;

/// Wire size of a QMI TLV header: 1-byte tag + 2-byte little-endian length.
pub const TLV_HEADER_LEN: usize = 3;

/// QMI WDS IPv4 family preference value (`0x04`).
pub const WDS_IP_FAMILY_IPV4: u8 = 0x04;

/// QMI WDS IPv6 family preference value (`0x06`).
pub const WDS_IP_FAMILY_IPV6: u8 = 0x06;

/// Errors produced while encoding or decoding QMI TLV streams.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlvError {
    /// Fewer than 3 bytes remained when reading a TLV header.
    TruncatedHeader { offset: usize, remaining: usize },
    /// Declared TLV value length exceeds the remaining buffer bytes.
    TruncatedValue {
        tag: u8,
        declared_len: u16,
        available: usize,
        offset: usize,
    },
    /// Attempted to encode a value whose length exceeds `u16::MAX`.
    ValueTooLarge { tag: u8, len: usize },
    /// Decoded TLV value length does not match the expected fixed width.
    InvalidLength {
        tag: u8,
        expected: usize,
        actual: usize,
    },
}

impl fmt::Display for TlvError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::TruncatedHeader { offset, remaining } => write!(
                f,
                "truncated QMI TLV header at offset {offset}: only {remaining} byte(s) left"
            ),
            Self::TruncatedValue {
                tag,
                declared_len,
                available,
                offset,
            } => write!(
                f,
                "truncated QMI TLV 0x{tag:02x} at offset {offset}: declared {declared_len} byte(s), {available} available"
            ),
            Self::ValueTooLarge { tag, len } => write!(
                f,
                "QMI TLV 0x{tag:02x} value length {len} exceeds u16::MAX"
            ),
            Self::InvalidLength {
                tag,
                expected,
                actual,
            } => write!(
                f,
                "QMI TLV 0x{tag:02x} expected {expected} byte(s), got {actual}"
            ),
        }
    }
}

/// Borrowed view of a single QMI Type-Length-Value element.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QmiTlv<'a> {
    /// 8-bit TLV type/tag identifier.
    pub tag: u8,
    /// Raw little-endian payload bytes.
    pub value: &'a [u8],
}

impl<'a> QmiTlv<'a> {
    /// Construct a new borrowed TLV view.
    #[inline]
    pub const fn new(tag: u8, value: &'a [u8]) -> Self {
        Self { tag, value }
    }

    /// Payload length in bytes.
    #[inline]
    pub const fn len(&self) -> usize {
        self.value.len()
    }

    /// Returns `true` if the payload is empty.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.value.is_empty()
    }

    /// Total wire length including the 3-byte TLV header.
    #[inline]
    pub const fn encoded_len(&self) -> usize {
        TLV_HEADER_LEN + self.value.len()
    }

    /// Decode a 1-byte unsigned integer payload.
    #[inline]
    pub fn as_u8(&self) -> Result<u8, TlvError> {
        if self.value.len() != 1 {
            return Err(TlvError::InvalidLength {
                tag: self.tag,
                expected: 1,
                actual: self.value.len(),
            });
        }
        Ok(self.value[0])
    }

    /// Decode a 2-byte little-endian unsigned integer payload (unaligned-safe).
    #[inline]
    pub fn as_u16(&self) -> Result<u16, TlvError> {
        if self.value.len() != 2 {
            return Err(TlvError::InvalidLength {
                tag: self.tag,
                expected: 2,
                actual: self.value.len(),
            });
        }
        Ok(read_le_u16(self.value))
    }

    /// Decode a 4-byte little-endian unsigned integer payload (unaligned-safe).
    #[inline]
    pub fn as_u32(&self) -> Result<u32, TlvError> {
        if self.value.len() != 4 {
            return Err(TlvError::InvalidLength {
                tag: self.tag,
                expected: 4,
                actual: self.value.len(),
            });
        }
        Ok(read_le_u32(self.value))
    }

    /// Decode an 8-byte little-endian unsigned integer payload (unaligned-safe).
    #[inline]
    pub fn as_u64(&self) -> Result<u64, TlvError> {
        if self.value.len() != 8 {
            return Err(TlvError::InvalidLength {
                tag: self.tag,
                expected: 8,
                actual: self.value.len(),
            });
        }
        Ok(read_le_u64(self.value))
    }

    /// Decode a pair of 4-byte little-endian `u32` values (e.g., `ep_type` + `iface_id`).
    #[inline]
    pub fn as_u32_pair(&self) -> Result<(u32, u32), TlvError> {
        if self.value.len() != 8 {
            return Err(TlvError::InvalidLength {
                tag: self.tag,
                expected: 8,
                actual: self.value.len(),
            });
        }
        Ok((read_le_u32(&self.value[0..4]), read_le_u32(&self.value[4..8])))
    }
}

#[inline(always)]
fn read_le_u16(bytes: &[u8]) -> u16 {
    u16::from_le_bytes([bytes[0], bytes[1]])
}

#[inline(always)]
fn read_le_u32(bytes: &[u8]) -> u32 {
    u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

#[inline(always)]
fn read_le_u64(bytes: &[u8]) -> u64 {
    u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ])
}

/// Zero-copy, unaligned-safe QMI TLV wire stream scanner.
///
/// Uses branch-minimal slice advancement and little-endian byte loads that
/// compile cleanly to unaligned AArch64/NEON loads without UB.
#[derive(Debug, Clone, Copy)]
pub struct TlvReader<'a> {
    buf: &'a [u8],
    offset: usize,
    failed: bool,
}

impl<'a> TlvReader<'a> {
    /// Create a new reader over a raw QMI TLV payload slice.
    #[inline]
    pub const fn new(buf: &'a [u8]) -> Self {
        Self {
            buf,
            offset: 0,
            failed: false,
        }
    }

    /// Current byte offset from the start of the underlying slice.
    #[inline]
    pub const fn offset(&self) -> usize {
        self.offset
    }

    /// Remaining unread bytes in the TLV stream.
    #[inline]
    pub fn remaining(&self) -> &'a [u8] {
        &self.buf[self.offset..]
    }

    /// Returns `true` when all bytes have been consumed.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.offset >= self.buf.len()
    }

    /// Parse the next TLV from the stream.
    ///
    /// Returns `None` at clean EOF, `Some(Ok(tlv))` for a valid TLV, or
    /// `Some(Err(err))` on truncated/malformed input.
    #[inline]
    pub fn next_tlv(&mut self) -> Option<Result<QmiTlv<'a>, TlvError>> {
        if self.failed || self.offset >= self.buf.len() {
            return None;
        }

        let start = self.offset;
        let rem = &self.buf[start..];
        if rem.len() < TLV_HEADER_LEN {
            self.failed = true;
            return Some(Err(TlvError::TruncatedHeader {
                offset: start,
                remaining: rem.len(),
            }));
        }

        let tag = rem[0];
        let declared_len = read_le_u16(&rem[1..3]);
        let payload_len = usize::from(declared_len);
        let available = rem.len() - TLV_HEADER_LEN;

        if payload_len > available {
            self.failed = true;
            return Some(Err(TlvError::TruncatedValue {
                tag,
                declared_len,
                available,
                offset: start,
            }));
        }

        let value_start = start + TLV_HEADER_LEN;
        let value_end = value_start + payload_len;
        self.offset = value_end;

        Some(Ok(QmiTlv {
            tag,
            value: &self.buf[value_start..value_end],
        }))
    }

    /// Scan from the current position for the first TLV matching `target_tag`.
    ///
    /// Does not mutate `self`. Returns `Err` if malformed framing is encountered
    /// before finding the tag.
    pub fn find_tag(&self, target_tag: u8) -> Result<Option<QmiTlv<'a>>, TlvError> {
        let mut cursor = *self;
        while let Some(item) = cursor.next_tlv() {
            let tlv = item?;
            if tlv.tag == target_tag {
                return Ok(Some(tlv));
            }
        }
        Ok(None)
    }

    /// Validate all remaining TLVs in the stream and return their count.
    pub fn validate_all(&self) -> Result<usize, TlvError> {
        let mut cursor = *self;
        let mut count = 0usize;
        while let Some(item) = cursor.next_tlv() {
            let _ = item?;
            count += 1;
        }
        Ok(count)
    }

    /// Collect all remaining TLVs into a `Vec`.
    pub fn collect_all(&self) -> Result<Vec<QmiTlv<'a>>, TlvError> {
        let mut cursor = *self;
        let mut out = Vec::new();
        while let Some(item) = cursor.next_tlv() {
            out.push(item?);
        }
        Ok(out)
    }
}

impl<'a> Iterator for TlvReader<'a> {
    type Item = Result<QmiTlv<'a>, TlvError>;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        self.next_tlv()
    }
}

/// Little-endian QMI TLV wire encoder backed by an owned `Vec<u8>`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TlvWriter {
    buf: Vec<u8>,
}

impl TlvWriter {
    /// Create an empty TLV writer.
    #[inline]
    pub const fn new() -> Self {
        Self { buf: Vec::new() }
    }

    /// Create an empty TLV writer with pre-allocated byte capacity.
    #[inline]
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            buf: Vec::with_capacity(capacity),
        }
    }

    /// Append a raw TLV payload. Fails if `value.len() > u16::MAX`.
    #[inline]
    pub fn write_raw(&mut self, tag: u8, value: &[u8]) -> Result<&mut Self, TlvError> {
        let len = u16::try_from(value.len()).map_err(|_| TlvError::ValueTooLarge {
            tag,
            len: value.len(),
        })?;
        self.buf.reserve(TLV_HEADER_LEN + value.len());
        self.buf.push(tag);
        self.buf.extend_from_slice(&len.to_le_bytes());
        self.buf.extend_from_slice(value);
        Ok(self)
    }

    /// Append a 1-byte unsigned integer TLV.
    #[inline]
    pub fn write_u8(&mut self, tag: u8, value: u8) -> &mut Self {
        self.buf.extend_from_slice(&[tag, 1, 0, value]);
        self
    }

    /// Append a 2-byte little-endian unsigned integer TLV.
    #[inline]
    pub fn write_u16(&mut self, tag: u8, value: u16) -> &mut Self {
        let b = value.to_le_bytes();
        self.buf.extend_from_slice(&[tag, 2, 0, b[0], b[1]]);
        self
    }

    /// Append a 4-byte little-endian unsigned integer TLV.
    #[inline]
    pub fn write_u32(&mut self, tag: u8, value: u32) -> &mut Self {
        let b = value.to_le_bytes();
        self.buf
            .extend_from_slice(&[tag, 4, 0, b[0], b[1], b[2], b[3]]);
        self
    }

    /// Append an 8-byte little-endian unsigned integer TLV.
    #[inline]
    pub fn write_u64(&mut self, tag: u8, value: u64) -> &mut Self {
        let b = value.to_le_bytes();
        self.buf.extend_from_slice(&[
            tag, 8, 0, b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]);
        self
    }

    /// Append a packed pair of 4-byte little-endian `u32` values (8-byte payload).
    #[inline]
    pub fn write_u32_pair(&mut self, tag: u8, first: u32, second: u32) -> &mut Self {
        let a = first.to_le_bytes();
        let b = second.to_le_bytes();
        self.buf.extend_from_slice(&[
            tag, 8, 0, a[0], a[1], a[2], a[3], b[0], b[1], b[2], b[3],
        ]);
        self
    }

    /// View the encoded wire bytes so far.
    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        &self.buf
    }

    /// Number of encoded bytes currently buffered.
    #[inline]
    pub fn len(&self) -> usize {
        self.buf.len()
    }

    /// Returns `true` if no bytes have been written yet.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    /// Consume the writer and return the encoded byte vector.
    #[inline]
    pub fn into_vec(self) -> Vec<u8> {
        self.buf
    }
}

/// Ghidra-verified QMI data service endpoints used by `libqcrilDataModule.so`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum QmiDataEndpoint {
    /// Wireless Data Service (`service_id = 0x01`, `idl_version = 0xfe`, `max_msg = 6`).
    Wds = 0,
    /// Data System Determination (`service_id = 0x2a`, `idl_version = 0x5a`, `max_msg = 6`).
    Dsd = 1,
    /// Over-The-Top service (`service_id = 0x45`, `idl_version = 0x07`, `max_msg = 6`).
    Ott = 2,
    /// Persistent Device Configuration (`service_id = 0x24`, `idl_version = 0x12`, `max_msg = 6`).
    Pdc = 3,
}

/// Static descriptor for a QMI data service endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QmiEndpointDescriptor {
    pub endpoint: QmiDataEndpoint,
    pub name: &'static str,
    pub service_id: u32,
    pub idl_version: u32,
    pub max_msg: u32,
}

/// All 4 Ghidra-verified `libqcrilDataModule.so` QMI service descriptors.
pub const QMI_DATA_ENDPOINTS: [QmiEndpointDescriptor; 4] = [
    QmiEndpointDescriptor {
        endpoint: QmiDataEndpoint::Wds,
        name: "WDS",
        service_id: 0x01,
        idl_version: 0xfe,
        max_msg: 6,
    },
    QmiEndpointDescriptor {
        endpoint: QmiDataEndpoint::Dsd,
        name: "DSD",
        service_id: 0x2a,
        idl_version: 0x5a,
        max_msg: 6,
    },
    QmiEndpointDescriptor {
        endpoint: QmiDataEndpoint::Ott,
        name: "OTT",
        service_id: 0x45,
        idl_version: 0x07,
        max_msg: 6,
    },
    QmiEndpointDescriptor {
        endpoint: QmiDataEndpoint::Pdc,
        name: "PDC",
        service_id: 0x24,
        idl_version: 0x12,
        max_msg: 6,
    },
];

impl QmiDataEndpoint {
    /// Return the static descriptor for this endpoint.
    #[inline]
    pub const fn descriptor(self) -> &'static QmiEndpointDescriptor {
        &QMI_DATA_ENDPOINTS[self as usize]
    }

    /// Return the QMI service ID for this endpoint.
    #[inline]
    pub const fn service_id(self) -> u32 {
        self.descriptor().service_id
    }

    /// Return the Ghidra-verified IDL version for this endpoint.
    #[inline]
    pub const fn idl_version(self) -> u32 {
        self.descriptor().idl_version
    }

    /// Return the maximum message slot / table bound for this endpoint.
    #[inline]
    pub const fn max_msg(self) -> u32 {
        self.descriptor().max_msg
    }

    /// Look up an endpoint by its QMI service ID.
    #[inline]
    pub const fn from_service_id(service_id: u32) -> Option<Self> {
        match service_id {
            0x01 => Some(Self::Wds),
            0x2a => Some(Self::Dsd),
            0x45 => Some(Self::Ott),
            0x24 => Some(Self::Pdc),
            _ => None,
        }
    }
}

/// WDS (`service_id = 0x01`, `idl_version = 0xfe`, `max_msg = 6`) message IDs.
pub mod wds {
    pub const SERVICE_ID: u32 = 0x01;
    pub const IDL_VERSION: u32 = 0xfe;
    pub const MAX_MSG: u32 = 6;

    pub const EVENT_DORMANCY: u16 = 0x0001;
    pub const INDICATION_REGISTER: u16 = 0x0003;
    pub const GO_DORMANT: u16 = 0x0025;
    pub const GET_RUNTIME_SETTINGS: u16 = 0x002d;
    pub const GET_DORMANCY_STATUS: u16 = 0x0030;
    pub const GET_DEFAULT_PROFILE_NUM: u16 = 0x0049;
    pub const SET_DEFAULT_PROFILE_NUM: u16 = 0x004a;
    pub const SET_CLIENT_IP_FAMILY_PREF: u16 = 0x004d;
    pub const GET_PDN_THROTTLE_INFO: u16 = 0x006c;
    pub const GET_APN_OP_RESERVED_PCO_LIST: u16 = 0x0073;
    pub const GET_LTE_ATTACH_PARAMS: u16 = 0x0085;
    pub const EXTENDED_IP_CONFIG_IND: u16 = 0x008c;
    pub const SET_LTE_ATTACH_PDN_LIST: u16 = 0x0093;
    pub const GET_LTE_ATTACH_PDN_LIST: u16 = 0x0094;
    pub const HANDOFF_INFORMATION_IND: u16 = 0x009b;
    pub const BIND_MUX_DATA_PORT: u16 = 0x00a2;
    pub const GET_CAPABILITIES: u16 = 0x00a9;
    pub const BIND_SUBSCRIPTION: u16 = 0x00af;
    pub const PDN_THROTTLE_INFO_IND: u16 = 0x00d4;
    pub const MODEM_ASSISTED_KA_START: u16 = 0x00d6;
    pub const MODEM_ASSISTED_KA_STATUS_IND: u16 = 0x00d7;
    pub const MODEM_ASSISTED_KA_STOP: u16 = 0x00d8;
    pub const BEARER_TECH_EX_IND: u16 = 0x00f3;
    pub const BEARER_ALLOCATION_IND: u16 = 0x00f4;
    pub const GET_CAPABILITIES_EX: u16 = 0x0100;
    pub const PDN_THROTTLE_INFO_EX: u16 = 0x0101;
    pub const REG_REJECT_IND: u16 = 0x0103;
    pub const SLICING_TD_INFO_IND: u16 = 0x010d;
    pub const GET_SLICING_TD_INFO: u16 = 0x010e;
    pub const PDU_SESSION_PARAM_LOOKUP: u16 = 0x010f;
    pub const ROUTE_CHANGE_IND: u16 = 0x0110;
    pub const AMBR_IND: u16 = 0x011f;
    pub const EXT_MSG_0123: u16 = 0x0123;
    pub const EXT_MSG_0126: u16 = 0x0126;
    pub const EXT_MSG_0127: u16 = 0x0127;

    /// TLV tags for `BIND_MUX_DATA_PORT` (`0x00a2`).
    pub const TLV_BIND_MUX_EP_ID: u8 = 0x10;
    pub const TLV_BIND_MUX_ID: u8 = 0x11;
    pub const TLV_BIND_MUX_CLIENT_TYPE: u8 = 0x13;

    /// TLV tag for `BIND_SUBSCRIPTION` (`0x00af`).
    pub const TLV_BIND_SUBSCRIPTION_ID: u8 = 0x01;

    /// TLV tag for `SET_CLIENT_IP_FAMILY_PREF` (`0x004d`).
    pub const TLV_IP_FAMILY_PREF: u8 = 0x01;
}

/// DSD (`service_id = 0x2a`, `idl_version = 0x5a`, `max_msg = 6`) message IDs.
pub mod dsd {
    pub const SERVICE_ID: u32 = 0x2a;
    pub const IDL_VERSION: u32 = 0x5a;
    pub const MAX_MSG: u32 = 6;

    pub const GET_SYSTEM_STATUS: u16 = 0x0024;
    pub const SYSTEM_STATUS_CHANGE: u16 = 0x0025;
    pub const SYSTEM_STATUS_IND: u16 = 0x0026;
    pub const BIND_SUBSCRIPTION: u16 = 0x0027;
    pub const GET_BIND_SUBSCRIPTION: u16 = 0x0029;
    pub const SET_APN_INFO: u16 = 0x0032;
    pub const GET_APN_INFO: u16 = 0x0034;
    pub const THERMAL_INFO_CHANGE: u16 = 0x0038;
    pub const SYSTEM_STATUS_V2_IND: u16 = 0x0044;
    pub const SET_CAPABILITY: u16 = 0x0046;
    pub const GET_CAPABILITY: u16 = 0x0047;
    pub const SWITCH_DDS: u16 = 0x004e;
    pub const GET_CURRENT_DDS: u16 = 0x004f;
    pub const CURRENT_DDS_IND: u16 = 0x0050;
    pub const SET_QUALITY_MEASUREMENT_POLICY: u16 = 0x0052;
    pub const ROAMING_STATUS_CHANGE: u16 = 0x0058;
    pub const REGISTER_UI_INFO_EVENTS: u16 = 0x0065;
    pub const GET_UI_INFO: u16 = 0x0066;
    pub const UI_INFO_IND: u16 = 0x0067;
    pub const AP_ASSIST_APN_PREF_SYS_CHANGE: u16 = 0x0068;
    pub const AP_ASSIST_APN_PREF_SYS_IND: u16 = 0x0069;
    pub const XIAOMI_4_5G_TRIGGER_IND_A: u16 = 0x006a;
    pub const XIAOMI_4_5G_TRIGGER_IND_B: u16 = 0x006b;
    pub const AP_ASSIST_IWLAN_STATUS_IND: u16 = 0x006c;
    pub const AP_ASSIST_IWLAN_CAPABILITY: u16 = 0x006d;
    pub const GET_APN_PREF_SYS_V2: u16 = 0x0071;
    pub const APN_PREF_SYS_V2_IND: u16 = 0x0072;
    pub const EXT_MSG_0074: u16 = 0x0074;
    pub const EXT_MSG_0075: u16 = 0x0075;
    pub const EXT_MSG_0076: u16 = 0x0076;
    pub const EXT_MSG_0077: u16 = 0x0077;
    pub const EXT_MSG_0078: u16 = 0x0078;
    pub const EXT_MSG_0079: u16 = 0x0079;
}

/// OTT (`service_id = 0x45`, `idl_version = 7`, `max_msg = 6`) message IDs.
pub mod ott {
    pub const SERVICE_ID: u32 = 0x45;
    pub const IDL_VERSION: u32 = 7;
    pub const MAX_MSG: u32 = 6;

    pub const BIND_SUBSCRIPTION: u16 = 0x0020;
    pub const INDICATION_REGISTER: u16 = 0x0022;
    pub const CONFIGURE_UL_THROUGHPUT_SETTINGS: u16 = 0x0023;
    pub const QUERY_UL_THROUGHPUT_REPORTING_STATUS: u16 = 0x0026;
    pub const UL_THROUGHPUT_INFO_IND: u16 = 0x0027;
    pub const CONFIGURE_DL_THROUGHPUT_SETTINGS: u16 = 0x0028;
    pub const DL_THROUGHPUT_INFO_IND: u16 = 0x002b;
    pub const QUERY_DL_THROUGHPUT_REPORTING_STATUS: u16 = 0x002c;
}

/// PDC (`service_id = 0x24`, `idl_version = 0x12`, `max_msg = 6`) message IDs.
pub mod pdc {
    pub const SERVICE_ID: u32 = 0x24;
    pub const IDL_VERSION: u32 = 0x12;
    pub const MAX_MSG: u32 = 6;

    pub const INDICATION_REGISTER: u16 = 0x0020;
    pub const GET_FEATURE: u16 = 0x002f;
    pub const REFRESH_IND: u16 = 0x0031;
}

/// WDS `BIND_MUX_DATA_PORT` (`0x00a2`) request parameters exported for FFI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct MuxPortBinding {
    /// Peripheral endpoint type (e.g., `DATA_EP_TYPE_BAM_DMUX`, `HSUSB`, `PCIE`, `EMBEDDED`).
    pub ep_type: u32,
    /// Peripheral interface ID.
    pub iface_id: u32,
    /// RMNET / QMAP mux channel ID.
    pub mux_id: u8,
    /// WDS client type enum value.
    pub client_type: u32,
}

/// Encode a QMI WDS `BIND_MUX_DATA_PORT` (`0x00a2`) TLV payload.
///
/// Wire layout:
/// - TLV `0x10` (8 bytes): `ep_type` (LE `u32`) || `iface_id` (LE `u32`)
/// - TLV `0x11` (1 byte):  `mux_id` (`u8`)
/// - TLV `0x13` (4 bytes): `client_type` (LE `u32`)
pub fn encode_wds_bind_mux_port(binding: &MuxPortBinding) -> Vec<u8> {
    // 3+8 + 3+1 + 3+4 = 22 bytes total.
    let mut writer = TlvWriter::with_capacity(22);
    writer
        .write_u32_pair(wds::TLV_BIND_MUX_EP_ID, binding.ep_type, binding.iface_id)
        .write_u8(wds::TLV_BIND_MUX_ID, binding.mux_id)
        .write_u32(wds::TLV_BIND_MUX_CLIENT_TYPE, binding.client_type);
    writer.into_vec()
}

/// Encode a QMI WDS `BIND_SUBSCRIPTION` (`0x00af`) TLV payload.
///
/// Wire layout:
/// - TLV `0x01` (4 bytes): `subs_id` (LE `u32`)
pub fn encode_wds_bind_subscription(subs_id: u32) -> Vec<u8> {
    let mut writer = TlvWriter::with_capacity(7);
    writer.write_u32(wds::TLV_BIND_SUBSCRIPTION_ID, subs_id);
    writer.into_vec()
}

/// Encode a QMI WDS `SET_CLIENT_IP_FAMILY_PREF` (`0x004d`) TLV payload.
///
/// Wire layout:
/// - TLV `0x01` (1 byte): `6` (`WDS_IP_FAMILY_IPV6`) when `ipv6` is `true`,
///   or `4` (`WDS_IP_FAMILY_IPV4`) when `ipv6` is `false`.
pub fn encode_wds_set_ip_family(ipv6: bool) -> Vec<u8> {
    let family = if ipv6 {
        WDS_IP_FAMILY_IPV6
    } else {
        WDS_IP_FAMILY_IPV4
    };
    let mut writer = TlvWriter::with_capacity(4);
    writer.write_u8(wds::TLV_IP_FAMILY_PREF, family);
    writer.into_vec()
}

/// Returns `true` if `msg_id` is a Xiaomi 4.5G DSD indication trigger (`0x006a` or `0x006b`).
#[inline]
pub const fn is_xiaomi_4_5g_dsd_ind(msg_id: u16) -> bool {
    matches!(
        msg_id,
        dsd::XIAOMI_4_5G_TRIGGER_IND_A | dsd::XIAOMI_4_5G_TRIGGER_IND_B
    )
}

/// Returns `true` if `msg_id` is the Xiaomi/modem-assisted TCP keepalive WDS indication (`0x00d7`).
#[inline]
pub const fn is_xiaomi_tcp_ka_wds_ind(msg_id: u16) -> bool {
    msg_id == wds::MODEM_ASSISTED_KA_STATUS_IND
}

/// Classify a QMI message ID for a given `libqcrilDataModule.so` data endpoint.
///
/// Returns `Some(name)` for all Ghidra-verified message IDs belonging to `endpoint`,
/// or `None` if unrecognized.
pub const fn classify_endpoint_msg(endpoint: QmiDataEndpoint, msg_id: u16) -> Option<&'static str> {
    match endpoint {
        QmiDataEndpoint::Wds => classify_wds_msg(msg_id),
        QmiDataEndpoint::Dsd => classify_dsd_msg(msg_id),
        QmiDataEndpoint::Ott => classify_ott_msg(msg_id),
        QmiDataEndpoint::Pdc => classify_pdc_msg(msg_id),
    }
}

const fn classify_wds_msg(msg_id: u16) -> Option<&'static str> {
    match msg_id {
        wds::EVENT_DORMANCY => Some("wds_event_dormancy"),
        wds::INDICATION_REGISTER => Some("wds_indication_register"),
        wds::GO_DORMANT => Some("wds_go_dormant"),
        wds::GET_RUNTIME_SETTINGS => Some("wds_get_runtime_settings"),
        wds::GET_DORMANCY_STATUS => Some("wds_get_dormancy_status"),
        wds::GET_DEFAULT_PROFILE_NUM => Some("wds_get_default_profile_num"),
        wds::SET_DEFAULT_PROFILE_NUM => Some("wds_set_default_profile_num"),
        wds::SET_CLIENT_IP_FAMILY_PREF => Some("wds_set_client_ip_family_pref"),
        wds::GET_PDN_THROTTLE_INFO => Some("wds_get_pdn_throttle_info"),
        wds::GET_APN_OP_RESERVED_PCO_LIST => Some("wds_get_apn_op_reserved_pco_list"),
        wds::GET_LTE_ATTACH_PARAMS => Some("wds_get_lte_attach_params"),
        wds::EXTENDED_IP_CONFIG_IND => Some("wds_extended_ip_config_ind"),
        wds::SET_LTE_ATTACH_PDN_LIST => Some("wds_set_lte_attach_pdn_list"),
        wds::GET_LTE_ATTACH_PDN_LIST => Some("wds_get_lte_attach_pdn_list"),
        wds::HANDOFF_INFORMATION_IND => Some("wds_handoff_information_ind"),
        wds::BIND_MUX_DATA_PORT => Some("wds_bind_mux_data_port"),
        wds::GET_CAPABILITIES => Some("wds_get_capabilities"),
        wds::BIND_SUBSCRIPTION => Some("wds_bind_subscription"),
        wds::PDN_THROTTLE_INFO_IND => Some("wds_pdn_throttle_info_ind"),
        wds::MODEM_ASSISTED_KA_START => Some("wds_modem_assisted_ka_start"),
        wds::MODEM_ASSISTED_KA_STATUS_IND => Some("wds_modem_assisted_ka_status_ind"),
        wds::MODEM_ASSISTED_KA_STOP => Some("wds_modem_assisted_ka_stop"),
        wds::BEARER_TECH_EX_IND => Some("wds_bearer_tech_ex_ind"),
        wds::BEARER_ALLOCATION_IND => Some("wds_bearer_allocation_ind"),
        wds::GET_CAPABILITIES_EX => Some("wds_get_capabilities_ex"),
        wds::PDN_THROTTLE_INFO_EX => Some("wds_pdn_throttle_info_ex"),
        wds::REG_REJECT_IND => Some("wds_reg_reject_ind"),
        wds::SLICING_TD_INFO_IND => Some("wds_slicing_td_info_ind"),
        wds::GET_SLICING_TD_INFO => Some("wds_get_slicing_td_info"),
        wds::PDU_SESSION_PARAM_LOOKUP => Some("wds_pdu_session_param_lookup"),
        wds::ROUTE_CHANGE_IND => Some("wds_route_change_ind"),
        wds::AMBR_IND => Some("wds_ambr_ind"),
        wds::EXT_MSG_0123 => Some("wds_ext_0123"),
        wds::EXT_MSG_0126 => Some("wds_ext_0126"),
        wds::EXT_MSG_0127 => Some("wds_ext_0127"),
        _ => None,
    }
}

const fn classify_dsd_msg(msg_id: u16) -> Option<&'static str> {
    match msg_id {
        dsd::GET_SYSTEM_STATUS => Some("dsd_get_system_status"),
        dsd::SYSTEM_STATUS_CHANGE => Some("dsd_system_status_change"),
        dsd::SYSTEM_STATUS_IND => Some("dsd_system_status_ind"),
        dsd::BIND_SUBSCRIPTION => Some("dsd_bind_subscription"),
        dsd::GET_BIND_SUBSCRIPTION => Some("dsd_get_bind_subscription"),
        dsd::SET_APN_INFO => Some("dsd_set_apn_info"),
        dsd::GET_APN_INFO => Some("dsd_get_apn_info"),
        dsd::THERMAL_INFO_CHANGE => Some("dsd_thermal_info_change"),
        dsd::SYSTEM_STATUS_V2_IND => Some("dsd_system_status_v2_ind"),
        dsd::SET_CAPABILITY => Some("dsd_set_capability"),
        dsd::GET_CAPABILITY => Some("dsd_get_capability"),
        dsd::SWITCH_DDS => Some("dsd_switch_dds"),
        dsd::GET_CURRENT_DDS => Some("dsd_get_current_dds"),
        dsd::CURRENT_DDS_IND => Some("dsd_current_dds_ind"),
        dsd::SET_QUALITY_MEASUREMENT_POLICY => Some("dsd_set_quality_measurement_policy"),
        dsd::ROAMING_STATUS_CHANGE => Some("dsd_roaming_status_change"),
        dsd::REGISTER_UI_INFO_EVENTS => Some("dsd_register_ui_info_events"),
        dsd::GET_UI_INFO => Some("dsd_get_ui_info"),
        dsd::UI_INFO_IND => Some("dsd_ui_info_ind"),
        dsd::AP_ASSIST_APN_PREF_SYS_CHANGE => Some("dsd_ap_assist_apn_pref_sys_change"),
        dsd::AP_ASSIST_APN_PREF_SYS_IND => Some("dsd_ap_assist_apn_pref_sys_ind"),
        dsd::XIAOMI_4_5G_TRIGGER_IND_A => Some("dsd_xiaomi_4_5g_trigger_ind_a"),
        dsd::XIAOMI_4_5G_TRIGGER_IND_B => Some("dsd_xiaomi_4_5g_trigger_ind_b"),
        dsd::AP_ASSIST_IWLAN_STATUS_IND => Some("dsd_ap_assist_iwlan_status_ind"),
        dsd::AP_ASSIST_IWLAN_CAPABILITY => Some("dsd_ap_assist_iwlan_capability"),
        dsd::GET_APN_PREF_SYS_V2 => Some("dsd_get_apn_pref_sys_v2"),
        dsd::APN_PREF_SYS_V2_IND => Some("dsd_apn_pref_sys_v2_ind"),
        dsd::EXT_MSG_0074 => Some("dsd_ext_0074"),
        dsd::EXT_MSG_0075 => Some("dsd_ext_0075"),
        dsd::EXT_MSG_0076 => Some("dsd_ext_0076"),
        dsd::EXT_MSG_0077 => Some("dsd_ext_0077"),
        dsd::EXT_MSG_0078 => Some("dsd_ext_0078"),
        dsd::EXT_MSG_0079 => Some("dsd_ext_0079"),
        _ => None,
    }
}

const fn classify_ott_msg(msg_id: u16) -> Option<&'static str> {
    match msg_id {
        ott::BIND_SUBSCRIPTION => Some("ott_bind_subscription"),
        ott::INDICATION_REGISTER => Some("ott_indication_register"),
        ott::CONFIGURE_UL_THROUGHPUT_SETTINGS => Some("ott_configure_ul_throughput_settings"),
        ott::QUERY_UL_THROUGHPUT_REPORTING_STATUS => {
            Some("ott_query_ul_throughput_reporting_status")
        }
        ott::UL_THROUGHPUT_INFO_IND => Some("ott_ul_throughput_info_ind"),
        ott::CONFIGURE_DL_THROUGHPUT_SETTINGS => Some("ott_configure_dl_throughput_settings"),
        ott::DL_THROUGHPUT_INFO_IND => Some("ott_dl_throughput_info_ind"),
        ott::QUERY_DL_THROUGHPUT_REPORTING_STATUS => {
            Some("ott_query_dl_throughput_reporting_status")
        }
        _ => None,
    }
}

const fn classify_pdc_msg(msg_id: u16) -> Option<&'static str> {
    match msg_id {
        pdc::INDICATION_REGISTER => Some("pdc_indication_register"),
        pdc::GET_FEATURE => Some("pdc_get_feature"),
        pdc::REFRESH_IND => Some("pdc_refresh_ind"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn tlv_roundtrip_primitives_and_raw() {
        let mut w = TlvWriter::new();
        w.write_u8(0x01, 0x7f)
            .write_u16(0x02, 0x1234)
            .write_u32(0x03, 0x89ab_cdef)
            .write_u64(0x04, 0x0102_0304_0506_0708)
            .write_u32_pair(0x10, 0x0000_0002, 0x0000_0005);
        w.write_raw(0x11, b"yasvara-qmi").expect("raw tlv fits");
        w.write_raw(0x12, &[]).expect("empty raw tlv fits");

        let wire = w.into_vec();
        let reader = TlvReader::new(&wire);
        assert_eq!(reader.validate_all(), Ok(7));

        let tlvs = reader.collect_all().expect("valid stream");
        assert_eq!(tlvs.len(), 7);
        assert_eq!(tlvs[0].tag, 0x01);
        assert_eq!(tlvs[0].as_u8(), Ok(0x7f));
        assert_eq!(tlvs[1].as_u16(), Ok(0x1234));
        assert_eq!(tlvs[2].as_u32(), Ok(0x89ab_cdef));
        assert_eq!(tlvs[3].as_u64(), Ok(0x0102_0304_0506_0708));
        assert_eq!(tlvs[4].as_u32_pair(), Ok((2, 5)));
        assert_eq!(tlvs[5].value, b"yasvara-qmi");
        assert!(tlvs[6].is_empty());
        assert_eq!(tlvs[6].encoded_len(), TLV_HEADER_LEN);

        // Unaligned find_tag scan
        let found = reader.find_tag(0x11).expect("scan succeeds").expect("tag 0x11");
        assert_eq!(found.value, b"yasvara-qmi");
        assert_eq!(reader.find_tag(0xff), Ok(None));
    }

    #[test]
    fn encode_wds_bind_mux_port_wire_and_roundtrip() {
        let binding = MuxPortBinding {
            ep_type: 2,     // HSUSB / embedded peripheral type
            iface_id: 4,    // interface 4
            mux_id: 0x81,   // RMNET mux channel 0x81
            client_type: 1, // tether / tethered or tethered/embedded client
        };

        let wire = encode_wds_bind_mux_port(&binding);
        let expected: &[u8] = &[
            0x10, 0x08, 0x00, 0x02, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, // ep_id
            0x11, 0x01, 0x00, 0x81, // mux_id
            0x13, 0x04, 0x00, 0x01, 0x00, 0x00, 0x00, // client_type
        ];
        assert_eq!(wire.as_slice(), expected);

        let reader = TlvReader::new(&wire);
        let ep = reader
            .find_tag(wds::TLV_BIND_MUX_EP_ID)
            .unwrap()
            .unwrap()
            .as_u32_pair()
            .unwrap();
        let mux = reader
            .find_tag(wds::TLV_BIND_MUX_ID)
            .unwrap()
            .unwrap()
            .as_u8()
            .unwrap();
        let client = reader
            .find_tag(wds::TLV_BIND_MUX_CLIENT_TYPE)
            .unwrap()
            .unwrap()
            .as_u32()
            .unwrap();
        assert_eq!(ep, (2, 4));
        assert_eq!(mux, 0x81);
        assert_eq!(client, 1);
    }

    #[test]
    fn encode_wds_bind_subscription_wire_and_roundtrip() {
        let wire = encode_wds_bind_subscription(1);
        assert_eq!(wire.as_slice(), &[0x01, 0x04, 0x00, 0x01, 0x00, 0x00, 0x00]);
        let tlv = TlvReader::new(&wire)
            .find_tag(wds::TLV_BIND_SUBSCRIPTION_ID)
            .unwrap()
            .unwrap();
        assert_eq!(tlv.as_u32(), Ok(1));
    }

    #[test]
    fn encode_wds_set_ip_family_ipv4_and_ipv6() {
        let v4 = encode_wds_set_ip_family(false);
        assert_eq!(v4.as_slice(), &[0x01, 0x01, 0x00, WDS_IP_FAMILY_IPV4]);
        assert_eq!(
            TlvReader::new(&v4).next_tlv().unwrap().unwrap().as_u8(),
            Ok(4)
        );

        let v6 = encode_wds_set_ip_family(true);
        assert_eq!(v6.as_slice(), &[0x01, 0x01, 0x00, WDS_IP_FAMILY_IPV6]);
        assert_eq!(
            TlvReader::new(&v6).next_tlv().unwrap().unwrap().as_u8(),
            Ok(6)
        );
    }

    #[test]
    fn xiaomi_indication_detectors() {
        assert!(is_xiaomi_4_5g_dsd_ind(0x006a));
        assert!(is_xiaomi_4_5g_dsd_ind(0x006b));
        assert!(!is_xiaomi_4_5g_dsd_ind(0x0069));
        assert!(!is_xiaomi_4_5g_dsd_ind(0x006c));

        assert!(is_xiaomi_tcp_ka_wds_ind(0x00d7));
        assert!(!is_xiaomi_tcp_ka_wds_ind(0x00d6));
        assert!(!is_xiaomi_tcp_ka_wds_ind(0x00d8));
    }

    #[test]
    fn endpoint_registry_and_classification() {
        assert_eq!(QmiDataEndpoint::Wds.service_id(), 0x01);
        assert_eq!(QmiDataEndpoint::Wds.idl_version(), 0xfe);
        assert_eq!(QmiDataEndpoint::Wds.max_msg(), 6);

        assert_eq!(QmiDataEndpoint::Dsd.service_id(), 0x2a);
        assert_eq!(QmiDataEndpoint::Dsd.idl_version(), 0x5a);
        assert_eq!(QmiDataEndpoint::Dsd.max_msg(), 6);

        assert_eq!(QmiDataEndpoint::Ott.idl_version(), 7);
        assert_eq!(QmiDataEndpoint::Ott.max_msg(), 6);

        assert_eq!(QmiDataEndpoint::Pdc.idl_version(), 0x12);
        assert_eq!(QmiDataEndpoint::Pdc.max_msg(), 6);

        // Verify all Ghidra-enumerated WDS message IDs classify
        let wds_ids: &[u16] = &[
            0x0001, 0x0003, 0x0025, 0x002d, 0x0030, 0x004a, 0x004d, 0x006c, 0x0073, 0x0085,
            0x008c, 0x0093, 0x0094, 0x009b, 0x00a2, 0x00a9, 0x00af, 0x00d4, 0x00d6, 0x00d7,
            0x00d8, 0x00f3, 0x00f4, 0x0100, 0x0101, 0x0103, 0x010d, 0x010e, 0x010f, 0x0110,
            0x011f, 0x0123, 0x0126, 0x0127,
        ];
        for &id in wds_ids {
            assert!(
                classify_endpoint_msg(QmiDataEndpoint::Wds, id).is_some(),
                "missing WDS classification for 0x{id:04x}"
            );
        }

        // Verify all Ghidra-enumerated DSD message IDs classify
        let dsd_ids: &[u16] = &[
            0x0024, 0x0025, 0x0026, 0x0027, 0x0029, 0x0032, 0x0034, 0x0038, 0x0044, 0x0046,
            0x0047, 0x004e, 0x004f, 0x0050, 0x0052, 0x0058, 0x0065, 0x0066, 0x0067, 0x0068,
            0x0069, 0x006a, 0x006b, 0x006c, 0x006d, 0x0071, 0x0072, 0x0074, 0x0075, 0x0076,
            0x0077, 0x0078, 0x0079,
        ];
        for &id in dsd_ids {
            assert!(
                classify_endpoint_msg(QmiDataEndpoint::Dsd, id).is_some(),
                "missing DSD classification for 0x{id:04x}"
            );
        }

        // Verify all OTT message IDs classify
        for &id in &[0x0020, 0x0022, 0x0023, 0x0026, 0x0027, 0x0028, 0x002b, 0x002c] {
            assert!(classify_endpoint_msg(QmiDataEndpoint::Ott, id).is_some());
        }

        // Verify all PDC message IDs classify
        for &id in &[0x0020, 0x002f, 0x0031] {
            assert!(classify_endpoint_msg(QmiDataEndpoint::Pdc, id).is_some());
        }

        // Unknown message IDs return None
        assert_eq!(classify_endpoint_msg(QmiDataEndpoint::Wds, 0xffff), None);
        assert_eq!(classify_endpoint_msg(QmiDataEndpoint::Dsd, 0x0001), None);
        assert_eq!(classify_endpoint_msg(QmiDataEndpoint::Ott, 0x0021), None);
        assert_eq!(classify_endpoint_msg(QmiDataEndpoint::Pdc, 0x0030), None);
    }

    #[test]
    fn malformed_tlv_rejection() {
        // 1-byte and 2-byte truncated headers
        assert_eq!(
            TlvReader::new(&[0x01]).next_tlv(),
            Some(Err(TlvError::TruncatedHeader {
                offset: 0,
                remaining: 1
            }))
        );
        assert_eq!(
            TlvReader::new(&[0x01, 0x04]).next_tlv(),
            Some(Err(TlvError::TruncatedHeader {
                offset: 0,
                remaining: 2
            }))
        );

        // Declared length exceeds available bytes
        assert_eq!(
            TlvReader::new(&[0x10, 0x08, 0x00, 0xaa, 0xbb]).next_tlv(),
            Some(Err(TlvError::TruncatedValue {
                tag: 0x10,
                declared_len: 8,
                available: 2,
                offset: 0
            }))
        );

        // Valid first TLV followed by truncated second TLV
        let bad_tail = [0x01, 0x01, 0x00, 0x42, 0x02, 0x04, 0x00, 0x01];
        let mut r = TlvReader::new(&bad_tail);
        assert_eq!(r.next_tlv().unwrap().unwrap().as_u8(), Ok(0x42));
        assert_eq!(
            r.next_tlv(),
            Some(Err(TlvError::TruncatedValue {
                tag: 0x02,
                declared_len: 4,
                available: 1,
                offset: 4
            }))
        );
        // Subsequent reads terminate cleanly after failure
        assert_eq!(r.next_tlv(), None);

        // Invalid width decoding
        let tlv = QmiTlv::new(0x01, &[1, 2, 3]);
        assert_eq!(
            tlv.as_u32(),
            Err(TlvError::InvalidLength {
                tag: 0x01,
                expected: 4,
                actual: 3
            })
        );

        // Oversized payload encoding rejected
        let huge = vec![0u8; usize::from(u16::MAX) + 1];
        let mut w = TlvWriter::new();
        assert_eq!(
            w.write_raw(0x99, &huge),
            Err(TlvError::ValueTooLarge {
                tag: 0x99,
                len: usize::from(u16::MAX) + 1
            })
        );
    }
}
