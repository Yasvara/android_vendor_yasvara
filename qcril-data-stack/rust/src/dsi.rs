// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Ghidra-verified `DsiWrapper` and pure-OSS `NETLINK_ROUTE` / RMNET control layer.
//!
//! Designed for `#![no_std]` + `extern crate alloc` builds of the Yasvara Full-OSS
//! modem data stack (`qcril-data-stack`), supporting both:
//! - Compatibility mapping for Qualcomm `libdsi_netctrl.so` ABI constants, events,
//!   584-byte `dsi_addr_info_t` structures, and the 26 required `dlopen` symbols.
//! - Pure-OSS `NETLINK_ROUTE` (`RTM_SETLINK`) packet generation so `rmnet_data*`
//!   links can be brought up/down and MTU-configured directly without `libdsi_netctrl.so`.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use core::mem::size_of;
use core::str;

// ---------------------------------------------------------------------------
// Core DSI status, IP version, authentication & radio tech constants
// ---------------------------------------------------------------------------

/// Standard `dsi_netctrl` success return code.
pub const DSI_SUCCESS: i32 = 0;
/// Standard `dsi_netctrl` error return code.
pub const DSI_ERROR: i32 = -1;

/// IPv4-only PDP/PDU session (`DSI_IP_VERSION_4`).
pub const DSI_IP_VERSION_4: i32 = 4;
/// IPv6-only PDP/PDU session (`DSI_IP_VERSION_6`).
pub const DSI_IP_VERSION_6: i32 = 6;
/// Dual-stack IPv4v6 PDP/PDU session (`DSI_IP_VERSION_4_6`).
pub const DSI_IP_VERSION_4_6: i32 = 10;

/// Authentication preference values (`dsi_auth_pref_t`).
pub const DSI_AUTH_PREF_PAP_CHAP_NOT_ALLOWED: i32 = 0;
pub const DSI_AUTH_PREF_PAP_ONLY_ALLOWED: i32 = 1;
pub const DSI_AUTH_PREF_CHAP_ONLY_ALLOWED: i32 = 2;
pub const DSI_AUTH_PREF_PAP_CHAP_BOTH_ALLOWED: i32 = 3;

/// Maximum APN length accepted by QMI WDS / DSI (`QMI_WDS_APN_NAME_MAX_V01`).
pub const DSI_MAX_APN_LEN: usize = 150;
/// Maximum username/password credential length (`QMI_WDS_USER_NAME_MAX_V01`).
pub const DSI_MAX_CREDENTIAL_LEN: usize = 127;
/// Maximum S-NSSAI TLV buffer length.
pub const DSI_MAX_SNSSAI_LEN: usize = 64;
/// Maximum OS App ID buffer length.
pub const DSI_MAX_APP_ID_LEN: usize = 255;

/// RFC 8200 minimum IPv6 link MTU (1280 octets).
pub const IPV6_MIN_MTU: u32 = 1280;

/// Linux socket address families used inside `dsi_addr_t::addr` (`sockaddr_storage`).
pub const AF_UNSPEC: u16 = 0;
pub const AF_INET: u16 = 2;
pub const AF_INET6: u16 = 10;

// ---------------------------------------------------------------------------
// All 20 `dsi_call_param_identifier_t` constants (1..=20)
// ---------------------------------------------------------------------------

pub const DSI_CALL_INFO_TECH_PREF: i32 = 1;
pub const DSI_CALL_INFO_UMTS_PROFILE_IDX: i32 = 2;
pub const DSI_CALL_INFO_CDMA_PROFILE_IDX: i32 = 3;
pub const DSI_CALL_INFO_APN_NAME: i32 = 4;
pub const DSI_CALL_INFO_USERNAME: i32 = 5;
pub const DSI_CALL_INFO_PASSWORD: i32 = 6;
pub const DSI_CALL_INFO_AUTH_PREF: i32 = 7;
pub const DSI_CALL_INFO_IP_VERSION: i32 = 8;
pub const DSI_CALL_INFO_EXT_TECH_PREF: i32 = 9;
pub const DSI_CALL_INFO_PCSF_ADDR_USING_PCO: i32 = 10;
pub const DSI_CALL_INFO_CALL_TYPE: i32 = 11;
pub const DSI_CALL_INFO_DISALLOW_ROAMING: i32 = 12;
pub const DSI_CALL_INFO_APN_TYPE: i32 = 13;
pub const DSI_CALL_INFO_BRINGUP_MODE: i32 = 14;
pub const DSI_CALL_INFO_PDU_ID: i32 = 15;
pub const DSI_CALL_INFO_PDU_TYPE: i32 = 16;
pub const DSI_CALL_INFO_SSC_MODE: i32 = 17;
pub const DSI_CALL_INFO_SNSSAI: i32 = 18;
pub const DSI_CALL_INFO_APP_ID: i32 = 19;
pub const DSI_CALL_INFO_ROUTE_SELECTION: i32 = 20;

/// Minimum valid `dsi_call_param_identifier_t` ID.
pub const DSI_CALL_PARAM_MIN: i32 = DSI_CALL_INFO_TECH_PREF;
/// Maximum valid `dsi_call_param_identifier_t` ID.
pub const DSI_CALL_PARAM_MAX: i32 = DSI_CALL_INFO_ROUTE_SELECTION;

/// Typed representation of all 20 Ghidra-verified `dsi_call_param_identifier_t` IDs (`1..=20`).
#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DsiCallParamId {
    TechPref = DSI_CALL_INFO_TECH_PREF,
    UmtsProfileIdx = DSI_CALL_INFO_UMTS_PROFILE_IDX,
    CdmaProfileIdx = DSI_CALL_INFO_CDMA_PROFILE_IDX,
    ApnName = DSI_CALL_INFO_APN_NAME,
    Username = DSI_CALL_INFO_USERNAME,
    Password = DSI_CALL_INFO_PASSWORD,
    AuthPref = DSI_CALL_INFO_AUTH_PREF,
    IpVersion = DSI_CALL_INFO_IP_VERSION,
    ExtTechPref = DSI_CALL_INFO_EXT_TECH_PREF,
    PcsfAddrUsingPco = DSI_CALL_INFO_PCSF_ADDR_USING_PCO,
    CallType = DSI_CALL_INFO_CALL_TYPE,
    DisallowRoaming = DSI_CALL_INFO_DISALLOW_ROAMING,
    ApnType = DSI_CALL_INFO_APN_TYPE,
    BringupMode = DSI_CALL_INFO_BRINGUP_MODE,
    PduId = DSI_CALL_INFO_PDU_ID,
    PduType = DSI_CALL_INFO_PDU_TYPE,
    SscMode = DSI_CALL_INFO_SSC_MODE,
    Snssai = DSI_CALL_INFO_SNSSAI,
    AppId = DSI_CALL_INFO_APP_ID,
    RouteSelection = DSI_CALL_INFO_ROUTE_SELECTION,
}

impl DsiCallParamId {
    /// Convert a raw `dsi_call_param_identifier_t` integer to `DsiCallParamId`.
    #[inline]
    pub const fn from_raw(raw: i32) -> Option<Self> {
        match raw {
            DSI_CALL_INFO_TECH_PREF => Some(Self::TechPref),
            DSI_CALL_INFO_UMTS_PROFILE_IDX => Some(Self::UmtsProfileIdx),
            DSI_CALL_INFO_CDMA_PROFILE_IDX => Some(Self::CdmaProfileIdx),
            DSI_CALL_INFO_APN_NAME => Some(Self::ApnName),
            DSI_CALL_INFO_USERNAME => Some(Self::Username),
            DSI_CALL_INFO_PASSWORD => Some(Self::Password),
            DSI_CALL_INFO_AUTH_PREF => Some(Self::AuthPref),
            DSI_CALL_INFO_IP_VERSION => Some(Self::IpVersion),
            DSI_CALL_INFO_EXT_TECH_PREF => Some(Self::ExtTechPref),
            DSI_CALL_INFO_PCSF_ADDR_USING_PCO => Some(Self::PcsfAddrUsingPco),
            DSI_CALL_INFO_CALL_TYPE => Some(Self::CallType),
            DSI_CALL_INFO_DISALLOW_ROAMING => Some(Self::DisallowRoaming),
            DSI_CALL_INFO_APN_TYPE => Some(Self::ApnType),
            DSI_CALL_INFO_BRINGUP_MODE => Some(Self::BringupMode),
            DSI_CALL_INFO_PDU_ID => Some(Self::PduId),
            DSI_CALL_INFO_PDU_TYPE => Some(Self::PduType),
            DSI_CALL_INFO_SSC_MODE => Some(Self::SscMode),
            DSI_CALL_INFO_SNSSAI => Some(Self::Snssai),
            DSI_CALL_INFO_APP_ID => Some(Self::AppId),
            DSI_CALL_INFO_ROUTE_SELECTION => Some(Self::RouteSelection),
            _ => None,
        }
    }

    /// Return the raw `i32` identifier value.
    #[inline]
    pub const fn as_raw(self) -> i32 {
        self as i32
    }
}

// ---------------------------------------------------------------------------
// All 14 Ghidra-verified `dsi_net_evt_t` event values
// ---------------------------------------------------------------------------

/// Ghidra-verified `dsi_net_evt_t` network event enumeration.
#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DsiNetEvent {
    Invalid = 0,
    NetIsConn = 1,
    NetNoNet = 2,
    PhyslinkDown = 3,
    PhyslinkUp = 4,
    NetReconfigured = 5,
    QosStatus = 6,
    NewAddr = 7,
    DelAddr = 8,
    PartialConn = 9,
    Handoff = 17,
    WdsConnected = 18,
    NewMtu = 19,
    ErrCallExists = 30,
}

impl DsiNetEvent {
    /// Map a raw `dsi_net_evt_t` integer to `DsiNetEvent`, defaulting unrecognized
    /// values to `DsiNetEvent::Invalid`.
    #[inline]
    pub const fn from_raw(raw: i32) -> Self {
        match raw {
            1 => Self::NetIsConn,
            2 => Self::NetNoNet,
            3 => Self::PhyslinkDown,
            4 => Self::PhyslinkUp,
            5 => Self::NetReconfigured,
            6 => Self::QosStatus,
            7 => Self::NewAddr,
            8 => Self::DelAddr,
            9 => Self::PartialConn,
            17 => Self::Handoff,
            18 => Self::WdsConnected,
            19 => Self::NewMtu,
            30 => Self::ErrCallExists,
            _ => Self::Invalid,
        }
    }

    /// Return the raw `i32` event discriminant.
    #[inline]
    pub const fn as_raw(self) -> i32 {
        self as i32
    }

    /// Returns `true` for events indicating an active or partially active connection.
    #[inline]
    pub const fn is_connected_event(self) -> bool {
        matches!(
            self,
            Self::NetIsConn
                | Self::PhyslinkUp
                | Self::NetReconfigured
                | Self::NewAddr
                | Self::PartialConn
                | Self::WdsConnected
        )
    }

    /// Human-readable static event name for diagnostics/logging.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Invalid => "DSI_EVT_INVALID",
            Self::NetIsConn => "DSI_EVT_NET_IS_CONN",
            Self::NetNoNet => "DSI_EVT_NET_NO_NET",
            Self::PhyslinkDown => "DSI_EVT_PHYSLINK_DOWN_STATE",
            Self::PhyslinkUp => "DSI_EVT_PHYSLINK_UP_STATE",
            Self::NetReconfigured => "DSI_EVT_NET_RECONFIGURED",
            Self::QosStatus => "DSI_EVT_QOS_STATUS_IND",
            Self::NewAddr => "DSI_EVT_NET_NEWADDR",
            Self::DelAddr => "DSI_EVT_NET_DELADDR",
            Self::PartialConn => "DSI_EVT_NET_PARTIAL_CONN",
            Self::Handoff => "DSI_EVT_NET_HANDOFF",
            Self::WdsConnected => "DSI_EVT_WDS_CONNECTED",
            Self::NewMtu => "DSI_EVT_NET_NEWMTU",
            Self::ErrCallExists => "DSI_EVT_ERR_CALL_EXISTS",
        }
    }
}

// ---------------------------------------------------------------------------
// 584-byte `dsi_addr_info_t` layout and safe parser
// ---------------------------------------------------------------------------

/// Exact ABI byte size of `dsi_addr_t` (`valid_addr` + 7-byte pad + 128-byte `sockaddr_storage`).
pub const DSI_ADDR_RAW_SIZE: usize = 136;
/// Exact ABI byte size of `dsi_addr_info_t` verified via Ghidra on 64-bit Android.
pub const DSI_ADDR_INFO_SIZE: usize = 584;

/// 128-byte, 8-byte-aligned `struct sockaddr_storage` wire representation.
#[repr(C, align(8))]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct DsiSockaddrStorage {
    pub raw: [u8; 128],
}

impl Default for DsiSockaddrStorage {
    fn default() -> Self {
        Self { raw: [0u8; 128] }
    }
}

impl fmt::Debug for DsiSockaddrStorage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let family = u16::from_ne_bytes([self.raw[0], self.raw[1]]);
        f.debug_struct("DsiSockaddrStorage")
            .field("ss_family", &family)
            .finish()
    }
}

/// 136-byte `dsi_addr_t` layout (`char valid_addr; struct sockaddr_storage addr;`).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DsiAddrRaw {
    pub valid_addr: u8,
    pub _pad: [u8; 7],
    pub addr: DsiSockaddrStorage,
}

/// Exact 584-byte `dsi_addr_info_t` C ABI layout.
///
/// Field offsets (64-bit LP64 / AArch64):
/// - `0..136`:   `iface_addr_s` (`DsiAddrRaw`, 136 bytes)
/// - `136..140`: `iface_mask` (`u32`, prefix length or netmask)
/// - `140..144`: `_pad0` (`u32`)
/// - `144..280`: `gtwy_addr_s` (`DsiAddrRaw`, 136 bytes)
/// - `280..284`: `gtwy_mask` (`u32`)
/// - `284..288`: `_pad1` (`u32`)
/// - `288..424`: `dnsp_addr_s` (`DsiAddrRaw`, 136 bytes)
/// - `424..560`: `dnss_addr_s` (`DsiAddrRaw`, 136 bytes)
/// - `560..564`: `valid_lft` (`u32`, IPv6 valid lifetime in seconds)
/// - `564..568`: `preferred_lft` (`u32`, IPv6 preferred lifetime in seconds)
/// - `568..584`: `reserved` (`[u8; 16]`, trailing extension/padding bytes)
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DsiAddrInfoRaw {
    pub iface_addr_s: DsiAddrRaw,
    pub iface_mask: u32,
    pub _pad0: u32,
    pub gtwy_addr_s: DsiAddrRaw,
    pub gtwy_mask: u32,
    pub _pad1: u32,
    pub dnsp_addr_s: DsiAddrRaw,
    pub dnss_addr_s: DsiAddrRaw,
    pub valid_lft: u32,
    pub preferred_lft: u32,
    pub reserved: [u8; 16],
}

const _: () = assert!(size_of::<DsiSockaddrStorage>() == 128);
const _: () = assert!(size_of::<DsiAddrRaw>() == DSI_ADDR_RAW_SIZE);
const _: () = assert!(size_of::<DsiAddrInfoRaw>() == DSI_ADDR_INFO_SIZE);

impl Default for DsiAddrInfoRaw {
    fn default() -> Self {
        Self {
            iface_addr_s: DsiAddrRaw::default(),
            iface_mask: 0,
            _pad0: 0,
            gtwy_addr_s: DsiAddrRaw::default(),
            gtwy_mask: 0,
            _pad1: 0,
            dnsp_addr_s: DsiAddrRaw::default(),
            dnss_addr_s: DsiAddrRaw::default(),
            valid_lft: 0,
            preferred_lft: 0,
            reserved: [0u8; 16],
        }
    }
}

/// Decoded `#![no_std]` IPv4 or IPv6 address in network byte order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IpAddrBytes {
    V4([u8; 4]),
    V6([u8; 16]),
}

impl IpAddrBytes {
    /// Returns `true` if this address is IPv6.
    #[inline]
    pub const fn is_ipv6(&self) -> bool {
        matches!(self, Self::V6(_))
    }

    /// Returns `true` if this address is IPv4.
    #[inline]
    pub const fn is_ipv4(&self) -> bool {
        matches!(self, Self::V4(_))
    }
}

impl fmt::Display for IpAddrBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::V4(o) => write!(f, "{}.{}.{}.{}", o[0], o[1], o[2], o[3]),
            Self::V6(b) => {
                for i in 0..8 {
                    if i > 0 {
                        f.write_str(":")?;
                    }
                    let seg = u16::from_be_bytes([b[i * 2], b[i * 2 + 1]]);
                    write!(f, "{:x}", seg)?;
                }
                Ok(())
            }
        }
    }
}

/// Safe parsed view of a 584-byte `dsi_addr_info_t` payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedIpAddr {
    pub iface: IpAddrBytes,
    pub iface_mask: u32,
    pub gateway: Option<IpAddrBytes>,
    pub gateway_mask: u32,
    pub dns_primary: Option<IpAddrBytes>,
    pub dns_secondary: Option<IpAddrBytes>,
    pub valid_lft: u32,
    pub preferred_lft: u32,
}

impl ParsedIpAddr {
    /// Returns `true` if the interface address is IPv6.
    #[inline]
    pub const fn is_ipv6(&self) -> bool {
        self.iface.is_ipv6()
    }
}

/// Safely decode a single 136-byte `dsi_addr_t` slice.
fn parse_dsi_addr_slice(slice: &[u8]) -> Option<IpAddrBytes> {
    if slice.len() < DSI_ADDR_RAW_SIZE {
        return None;
    }
    let valid = slice[0];
    if valid == 0 {
        return None;
    }
    let sa = &slice[8..136];
    let family = u16::from_le_bytes([sa[0], sa[1]]);
    match family {
        AF_INET => {
            // struct sockaddr_in: sin_family(0..2), sin_port(2..4), sin_addr(4..8)
            Some(IpAddrBytes::V4([sa[4], sa[5], sa[6], sa[7]]))
        }
        AF_INET6 => {
            // struct sockaddr_in6: sin6_family(0..2), sin6_port(2..4), sin6_flowinfo(4..8), sin6_addr(8..24)
            let mut v6 = [0u8; 16];
            v6.copy_from_slice(&sa[8..24]);
            Some(IpAddrBytes::V6(v6))
        }
        _ => None,
    }
}

#[inline]
fn read_u32_le(slice: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        slice[offset],
        slice[offset + 1],
        slice[offset + 2],
        slice[offset + 3],
    ])
}

/// Safely parse a 584-byte `dsi_addr_info_t` buffer into `ParsedIpAddr`.
///
/// Returns `None` if `raw.len() < 584`, if `iface_addr_s.valid_addr == 0`,
/// or if `iface_addr_s.addr` is neither `AF_INET` nor `AF_INET6`.
pub fn parse_dsi_addr_info(raw: &[u8]) -> Option<ParsedIpAddr> {
    if raw.len() < DSI_ADDR_INFO_SIZE {
        return None;
    }

    let iface = parse_dsi_addr_slice(&raw[0..136])?;
    let iface_mask = read_u32_le(raw, 136);
    let gateway = parse_dsi_addr_slice(&raw[144..280]);
    let gateway_mask = read_u32_le(raw, 280);
    let dns_primary = parse_dsi_addr_slice(&raw[288..424]);
    let dns_secondary = parse_dsi_addr_slice(&raw[424..560]);
    let valid_lft = read_u32_le(raw, 560);
    let preferred_lft = read_u32_le(raw, 564);

    Some(ParsedIpAddr {
        iface,
        iface_mask,
        gateway,
        gateway_mask,
        dns_primary,
        dns_secondary,
        valid_lft,
        preferred_lft,
    })
}

impl DsiAddrInfoRaw {
    /// Parse this `DsiAddrInfoRaw` struct into a safe `ParsedIpAddr`.
    pub fn parse(&self) -> Option<ParsedIpAddr> {
        let iface = parse_dsi_addr_raw(&self.iface_addr_s)?;
        let gateway = parse_dsi_addr_raw(&self.gtwy_addr_s);
        let dns_primary = parse_dsi_addr_raw(&self.dnsp_addr_s);
        let dns_secondary = parse_dsi_addr_raw(&self.dnss_addr_s);
        Some(ParsedIpAddr {
            iface,
            iface_mask: self.iface_mask,
            gateway,
            gateway_mask: self.gtwy_mask,
            dns_primary,
            dns_secondary,
            valid_lft: self.valid_lft,
            preferred_lft: self.preferred_lft,
        })
    }
}

fn parse_dsi_addr_raw(entry: &DsiAddrRaw) -> Option<IpAddrBytes> {
    if entry.valid_addr == 0 {
        return None;
    }
    let sa = &entry.addr.raw;
    let family = u16::from_le_bytes([sa[0], sa[1]]);
    match family {
        AF_INET => Some(IpAddrBytes::V4([sa[4], sa[5], sa[6], sa[7]])),
        AF_INET6 => {
            let mut v6 = [0u8; 16];
            v6.copy_from_slice(&sa[8..24]);
            Some(IpAddrBytes::V6(v6))
        }
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// IPv6 MTU clamping
// ---------------------------------------------------------------------------

/// Clamp a link MTU according to RFC 8200 IPv6 minimum MTU rules.
///
/// - Returns `0` when `mtu == 0` (meaning "unspecified / inherit modem default").
/// - For non-zero IPv6 MTUs, clamps to `>= IPV6_MIN_MTU` (`1280`).
/// - For IPv4-only links, returns `mtu` unchanged.
#[inline]
pub const fn clamp_mtu(mtu: u32, is_ipv6: bool) -> u32 {
    if mtu == 0 {
        return 0;
    }
    if is_ipv6 && mtu < IPV6_MIN_MTU {
        IPV6_MIN_MTU
    } else {
        mtu
    }
}

// ---------------------------------------------------------------------------
// 17-byte NUL-terminated RMNET device name (`DsiDeviceName`)
// ---------------------------------------------------------------------------

/// 17-byte NUL-terminated RMNET device name (up to 16 ASCII bytes + trailing `\0`),
/// e.g. `"rmnet_data0"`. Matches `DSI_CALL_INFO_DEVICE_NAME_MAX_LEN + 1`.
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct DsiDeviceName([u8; 17]);

impl DsiDeviceName {
    /// Maximum usable device name length excluding the trailing NUL byte.
    pub const MAX_LEN: usize = 16;
    /// Total fixed buffer length including the mandatory NUL terminator.
    pub const RAW_LEN: usize = 17;

    /// Construct an empty (all-zero) device name.
    #[inline]
    pub const fn empty() -> Self {
        Self([0u8; 17])
    }

    /// Construct from a raw byte slice, stopping at the first NUL byte and
    /// truncating to at most 16 bytes so byte 16 is always `\0`.
    pub fn from_bytes(src: &[u8]) -> Self {
        let mut buf = [0u8; 17];
        let limit = if src.len() < Self::MAX_LEN {
            src.len()
        } else {
            Self::MAX_LEN
        };
        let mut i = 0;
        while i < limit {
            if src[i] == 0 {
                break;
            }
            buf[i] = src[i];
            i += 1;
        }
        buf[16] = 0;
        Self(buf)
    }

    /// Construct from a UTF-8 string slice, truncating cleanly to `<= 16` bytes
    /// on a valid UTF-8 character boundary and guaranteeing NUL termination.
    pub fn from_str_truncated(s: &str) -> Self {
        let bytes = s.as_bytes();
        let mut end = if bytes.len() < Self::MAX_LEN {
            bytes.len()
        } else {
            Self::MAX_LEN
        };
        while end > 0 && !s.is_char_boundary(end) {
            end -= 1;
        }
        Self::from_bytes(&bytes[..end])
    }

    /// Return the device name bytes up to the first NUL terminator.
    pub fn as_bytes(&self) -> &[u8] {
        let mut len = 0;
        while len < Self::MAX_LEN && self.0[len] != 0 {
            len += 1;
        }
        &self.0[..len]
    }

    /// Return the device name as a `&str` (empty string if non-UTF-8).
    pub fn as_str(&self) -> &str {
        str::from_utf8(self.as_bytes()).unwrap_or("")
    }

    /// Access the underlying 17-byte NUL-terminated buffer.
    #[inline]
    pub const fn as_raw(&self) -> &[u8; 17] {
        &self.0
    }

    /// Returns `true` if the device name has zero length.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.0[0] == 0
    }

    /// Returns `true` if the name starts with `"rmnet_"`.
    #[inline]
    pub fn is_rmnet(&self) -> bool {
        self.as_bytes().starts_with(b"rmnet_")
    }
}

impl Default for DsiDeviceName {
    fn default() -> Self {
        Self::empty()
    }
}

impl fmt::Debug for DsiDeviceName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("DsiDeviceName")
            .field(&self.as_str())
            .finish()
    }
}

impl fmt::Display for DsiDeviceName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

// ---------------------------------------------------------------------------
// `DsiCallConfig` and `validate_dsi_param`
// ---------------------------------------------------------------------------

/// Validate a `dsi_set_data_call_param(hndl, param_id, &param_val)` invocation.
///
/// Checks that `param_id` is within `1..=20` and that `num_val` / `buf_len`
/// satisfy the Qualcomm DSI / 3GPP parameter bounds for that parameter ID.
pub fn validate_dsi_param(param_id: i32, num_val: i32, buf_len: usize) -> bool {
    let Some(id) = DsiCallParamId::from_raw(param_id) else {
        return false;
    };

    match id {
        DsiCallParamId::TechPref => num_val >= 0 && buf_len == 0,
        DsiCallParamId::UmtsProfileIdx => num_val >= 0 && buf_len == 0,
        DsiCallParamId::CdmaProfileIdx => num_val >= 0 && buf_len == 0,
        DsiCallParamId::ApnName => buf_len > 0 && buf_len <= DSI_MAX_APN_LEN,
        DsiCallParamId::Username => buf_len <= DSI_MAX_CREDENTIAL_LEN,
        DsiCallParamId::Password => buf_len <= DSI_MAX_CREDENTIAL_LEN,
        DsiCallParamId::AuthPref => {
            (DSI_AUTH_PREF_PAP_CHAP_NOT_ALLOWED..=DSI_AUTH_PREF_PAP_CHAP_BOTH_ALLOWED)
                .contains(&num_val)
                && buf_len == 0
        }
        DsiCallParamId::IpVersion => {
            matches!(
                num_val,
                DSI_IP_VERSION_4 | DSI_IP_VERSION_6 | DSI_IP_VERSION_4_6
            ) && buf_len == 0
        }
        DsiCallParamId::ExtTechPref => num_val >= 0 && buf_len == 0,
        DsiCallParamId::PcsfAddrUsingPco => (num_val == 0 || num_val == 1) && buf_len == 0,
        DsiCallParamId::CallType => num_val >= 0 && buf_len == 0,
        DsiCallParamId::DisallowRoaming => (num_val == 0 || num_val == 1) && buf_len == 0,
        DsiCallParamId::ApnType => num_val >= 0 && buf_len == 0,
        DsiCallParamId::BringupMode => num_val >= 0 && buf_len == 0,
        DsiCallParamId::PduId => (0..=255).contains(&num_val) && buf_len == 0,
        DsiCallParamId::PduType => num_val >= 0 && buf_len == 0,
        DsiCallParamId::SscMode => (0..=3).contains(&num_val) && buf_len == 0,
        DsiCallParamId::Snssai => buf_len > 0 && buf_len <= DSI_MAX_SNSSAI_LEN,
        DsiCallParamId::AppId => buf_len > 0 && buf_len <= DSI_MAX_APP_ID_LEN,
        DsiCallParamId::RouteSelection => num_val >= 0 && buf_len == 0,
    }
}

/// Structured configuration for a DSI / RMNET data call across all 20 parameter IDs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DsiCallConfig {
    pub tech_pref: i32,
    pub umts_profile_idx: Option<i32>,
    pub cdma_profile_idx: Option<i32>,
    pub apn_name: String,
    pub username: Option<String>,
    pub password: Option<String>,
    pub auth_pref: i32,
    pub ip_version: i32,
    pub ext_tech_pref: Option<i32>,
    pub pcsf_addr_using_pco: Option<i32>,
    pub call_type: Option<i32>,
    pub disallow_roaming: bool,
    pub apn_type: Option<i32>,
    pub bringup_mode: Option<i32>,
    pub pdu_id: Option<i32>,
    pub pdu_type: Option<i32>,
    pub ssc_mode: Option<i32>,
    pub snssai: Option<Vec<u8>>,
    pub app_id: Option<Vec<u8>>,
    pub route_selection: Option<i32>,
}

impl DsiCallConfig {
    /// Create a minimal valid data call configuration with the given APN and IP version.
    pub fn new(apn_name: &str, ip_version: i32) -> Self {
        Self {
            tech_pref: 0,
            umts_profile_idx: None,
            cdma_profile_idx: None,
            apn_name: String::from(apn_name),
            username: None,
            password: None,
            auth_pref: DSI_AUTH_PREF_PAP_CHAP_NOT_ALLOWED,
            ip_version,
            ext_tech_pref: None,
            pcsf_addr_using_pco: None,
            call_type: None,
            disallow_roaming: false,
            apn_type: None,
            bringup_mode: None,
            pdu_id: None,
            pdu_type: None,
            ssc_mode: None,
            snssai: None,
            app_id: None,
            route_selection: None,
        }
    }

    /// Returns `true` if IPv6 is enabled (either IPv6-only or dual-stack IPv4v6).
    #[inline]
    pub const fn uses_ipv6(&self) -> bool {
        self.ip_version == DSI_IP_VERSION_6 || self.ip_version == DSI_IP_VERSION_4_6
    }

    /// Validate all populated fields using `validate_dsi_param`.
    pub fn validate(&self) -> bool {
        if !validate_dsi_param(DSI_CALL_INFO_TECH_PREF, self.tech_pref, 0) {
            return false;
        }
        if !validate_dsi_param(DSI_CALL_INFO_APN_NAME, 0, self.apn_name.len()) {
            return false;
        }
        if !validate_dsi_param(DSI_CALL_INFO_AUTH_PREF, self.auth_pref, 0) {
            return false;
        }
        if !validate_dsi_param(DSI_CALL_INFO_IP_VERSION, self.ip_version, 0) {
            return false;
        }
        if let Some(v) = self.umts_profile_idx {
            if !validate_dsi_param(DSI_CALL_INFO_UMTS_PROFILE_IDX, v, 0) {
                return false;
            }
        }
        if let Some(v) = self.cdma_profile_idx {
            if !validate_dsi_param(DSI_CALL_INFO_CDMA_PROFILE_IDX, v, 0) {
                return false;
            }
        }
        if let Some(ref u) = self.username {
            if !validate_dsi_param(DSI_CALL_INFO_USERNAME, 0, u.len()) {
                return false;
            }
        }
        if let Some(ref p) = self.password {
            if !validate_dsi_param(DSI_CALL_INFO_PASSWORD, 0, p.len()) {
                return false;
            }
        }
        if let Some(v) = self.ext_tech_pref {
            if !validate_dsi_param(DSI_CALL_INFO_EXT_TECH_PREF, v, 0) {
                return false;
            }
        }
        if let Some(v) = self.pcsf_addr_using_pco {
            if !validate_dsi_param(DSI_CALL_INFO_PCSF_ADDR_USING_PCO, v, 0) {
                return false;
            }
        }
        if let Some(v) = self.call_type {
            if !validate_dsi_param(DSI_CALL_INFO_CALL_TYPE, v, 0) {
                return false;
            }
        }
        if !validate_dsi_param(
            DSI_CALL_INFO_DISALLOW_ROAMING,
            i32::from(self.disallow_roaming),
            0,
        ) {
            return false;
        }
        if let Some(v) = self.apn_type {
            if !validate_dsi_param(DSI_CALL_INFO_APN_TYPE, v, 0) {
                return false;
            }
        }
        if let Some(v) = self.bringup_mode {
            if !validate_dsi_param(DSI_CALL_INFO_BRINGUP_MODE, v, 0) {
                return false;
            }
        }
        if let Some(v) = self.pdu_id {
            if !validate_dsi_param(DSI_CALL_INFO_PDU_ID, v, 0) {
                return false;
            }
        }
        if let Some(v) = self.pdu_type {
            if !validate_dsi_param(DSI_CALL_INFO_PDU_TYPE, v, 0) {
                return false;
            }
        }
        if let Some(v) = self.ssc_mode {
            if !validate_dsi_param(DSI_CALL_INFO_SSC_MODE, v, 0) {
                return false;
            }
        }
        if let Some(ref s) = self.snssai {
            if !validate_dsi_param(DSI_CALL_INFO_SNSSAI, 0, s.len()) {
                return false;
            }
        }
        if let Some(ref a) = self.app_id {
            if !validate_dsi_param(DSI_CALL_INFO_APP_ID, 0, a.len()) {
                return false;
            }
        }
        if let Some(v) = self.route_selection {
            if !validate_dsi_param(DSI_CALL_INFO_ROUTE_SELECTION, v, 0) {
                return false;
            }
        }
        true
    }
}

// ---------------------------------------------------------------------------
// Pure-OSS `NETLINK_ROUTE` message builder (`RTM_SETLINK`)
// ---------------------------------------------------------------------------

/// Linux `NETLINK_ROUTE` protocol family number (`uapi/linux/netlink.h`).
pub const NETLINK_ROUTE: i32 = 0;
/// `RTM_SETLINK` message type (`uapi/linux/rtnetlink.h`).
pub const RTM_SETLINK: u16 = 19;
/// `NLM_F_REQUEST` flag (`uapi/linux/netlink.h`).
pub const NLM_F_REQUEST: u16 = 0x0001;
/// `NLM_F_ACK` flag (`uapi/linux/netlink.h`).
pub const NLM_F_ACK: u16 = 0x0004;
/// `IFF_UP` interface flag (`uapi/linux/if.h`).
pub const IFF_UP: u32 = 0x0001;
/// `IFLA_MTU` link attribute type (`uapi/linux/if_link.h`).
pub const IFLA_MTU: u16 = 4;

/// Size of `struct nlmsghdr` in bytes.
pub const NLMSGHDR_LEN: usize = 16;
/// Size of `struct ifinfomsg` in bytes.
pub const IFINFOMSG_LEN: usize = 16;
/// Size of `struct rtattr` header + `u32` payload (`IFLA_MTU`).
pub const RTA_U32_LEN: usize = 8;

/// Build a pure-OSS `NETLINK_ROUTE` `RTM_SETLINK` message that brings the
/// interface `ifindex` UP (`IFF_UP`) and optionally sets `IFLA_MTU` when `mtu > 0`.
///
/// Wire layout (native/little-endian on AArch64/x86_64):
/// - `0..16`:  `nlmsghdr` (`nlmsg_len`, `RTM_SETLINK`, `NLM_F_REQUEST | NLM_F_ACK`, `seq`, `pid=0`)
/// - `16..32`: `ifinfomsg` (`AF_UNSPEC`, pad=0, type=0, `ifindex`, `ifi_flags=IFF_UP`, `ifi_change=IFF_UP`)
/// - `32..40`: optional `rtattr` (`rta_len=8`, `rta_type=IFLA_MTU`, `mtu: u32`) when `mtu > 0`
pub fn build_rtm_setlink_up(ifindex: u32, mtu: u32, seq: u32) -> Vec<u8> {
    build_rtm_setlink(ifindex, IFF_UP, IFF_UP, mtu, seq)
}

/// Build a pure-OSS `NETLINK_ROUTE` `RTM_SETLINK` message that brings the
/// interface `ifindex` DOWN (`ifi_flags = 0`, `ifi_change = IFF_UP`).
pub fn build_rtm_setlink_down(ifindex: u32, seq: u32) -> Vec<u8> {
    build_rtm_setlink(ifindex, 0, IFF_UP, 0, seq)
}

fn build_rtm_setlink(
    ifindex: u32,
    ifi_flags: u32,
    ifi_change: u32,
    mtu: u32,
    seq: u32,
) -> Vec<u8> {
    let has_mtu = mtu > 0;
    let total_len = NLMSGHDR_LEN + IFINFOMSG_LEN + if has_mtu { RTA_U32_LEN } else { 0 };
    let mut buf = Vec::with_capacity(total_len);

    // struct nlmsghdr (16 bytes)
    buf.extend_from_slice(&(total_len as u32).to_ne_bytes()); // nlmsg_len
    buf.extend_from_slice(&RTM_SETLINK.to_ne_bytes()); // nlmsg_type
    buf.extend_from_slice(&(NLM_F_REQUEST | NLM_F_ACK).to_ne_bytes()); // nlmsg_flags
    buf.extend_from_slice(&seq.to_ne_bytes()); // nlmsg_seq
    buf.extend_from_slice(&0u32.to_ne_bytes()); // nlmsg_pid

    // struct ifinfomsg (16 bytes)
    buf.push(AF_UNSPEC as u8); // ifi_family
    buf.push(0u8); // __ifi_pad
    buf.extend_from_slice(&0u16.to_ne_bytes()); // ifi_type
    buf.extend_from_slice(&(ifindex as i32).to_ne_bytes()); // ifi_index
    buf.extend_from_slice(&ifi_flags.to_ne_bytes()); // ifi_flags
    buf.extend_from_slice(&ifi_change.to_ne_bytes()); // ifi_change

    // Optional struct rtattr for IFLA_MTU (8 bytes, 4-byte aligned)
    if has_mtu {
        buf.extend_from_slice(&(RTA_U32_LEN as u16).to_ne_bytes()); // rta_len
        buf.extend_from_slice(&IFLA_MTU.to_ne_bytes()); // rta_type
        buf.extend_from_slice(&mtu.to_ne_bytes()); // payload (u32)
    }

    buf
}

// ---------------------------------------------------------------------------
// All 26 Ghidra-verified `libdsi_netctrl.so` symbols
// ---------------------------------------------------------------------------

/// All 26 Ghidra-verified `libdsi_netctrl.so` symbols required when running in
/// legacy `dlopen` compatibility mode.
pub const DSI_REQUIRED_SYMBOLS: [&str; 26] = [
    "dsi_init",
    "dsi_init_ex",
    "dsi_init_ex2",
    "dsi_release",
    "dsi_get_data_srvc_hndl",
    "dsi_rel_data_srvc_hndl",
    "dsi_set_data_call_param",
    "dsi_start_data_call",
    "dsi_stop_data_call",
    "dsi_get_device_name",
    "dsi_get_ip_addr_count",
    "dsi_get_ip_addr",
    "dsi_get_link_mtu",
    "dsi_get_link_mtu_by_family",
    "dsi_get_call_end_reason",
    "dsi_get_call_tech",
    "dsi_get_current_data_bearer_tech",
    "dsi_get_current_data_channel_rate",
    "dsi_get_pkt_stats",
    "dsi_reset_pkt_stats",
    "dsi_iface_ioctl",
    "dsi_set_modem_subs_id",
    "dsi_get_qmi_port_name",
    "dsi_get_pcscf_addresses",
    "dsi_get_dual_ip_call_end_reason",
    "dsi_get_ip_addr_info_ex",
];

// ---------------------------------------------------------------------------
// `DsiWrapper` state machine (Ghidra-verified DSI + pure-OSS RMNET/Netlink)
// ---------------------------------------------------------------------------

/// Operating backend for `DsiWrapper`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DsiBackendMode {
    /// Pure-OSS mode: configures `rmnet_data*` links directly via `NETLINK_ROUTE`.
    PureOssNetlink,
    /// Legacy compatibility mode backed by `libdsi_netctrl.so`.
    LibDsiNetctrl,
}

/// Errors returned by `DsiWrapper` operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DsiError {
    NotInitialized,
    InvalidHandle,
    InvalidParam,
    InvalidConfig,
    InvalidIfIndex,
}

/// Per-call session tracked by `DsiWrapper`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DsiCallSession {
    pub handle: u32,
    pub config: DsiCallConfig,
    pub device_name: DsiDeviceName,
    pub ifindex: u32,
    pub mtu: u32,
    pub last_event: DsiNetEvent,
    pub ip_addr: Option<ParsedIpAddr>,
    pub active: bool,
}

/// Ghidra-verified `DsiWrapper` + pure-OSS Netlink/RMNET control layer.
#[derive(Debug)]
pub struct DsiWrapper {
    mode: DsiBackendMode,
    initialized: bool,
    next_handle: u32,
    netlink_seq: u32,
    sessions: Vec<DsiCallSession>,
}

impl DsiWrapper {
    /// Create a new uninitialized `DsiWrapper` for the selected backend mode.
    pub const fn new(mode: DsiBackendMode) -> Self {
        Self {
            mode,
            initialized: false,
            next_handle: 1,
            netlink_seq: 1,
            sessions: Vec::new(),
        }
    }

    /// Initialize the wrapper (analogous to `dsi_init_ex2`).
    pub fn init(&mut self) -> Result<(), DsiError> {
        self.initialized = true;
        Ok(())
    }

    /// Tear down all tracked sessions and mark the wrapper uninitialized (`dsi_release`).
    pub fn release(&mut self) {
        self.sessions.clear();
        self.initialized = false;
    }

    /// Returns `true` if `init()` has succeeded and `release()` has not been called.
    #[inline]
    pub const fn is_initialized(&self) -> bool {
        self.initialized
    }

    /// Return the configured backend mode.
    #[inline]
    pub const fn mode(&self) -> DsiBackendMode {
        self.mode
    }

    /// Allocate a new data service handle (`dsi_get_data_srvc_hndl`).
    pub fn get_data_srvc_hndl(
        &mut self,
        config: DsiCallConfig,
        device_name: DsiDeviceName,
    ) -> Result<u32, DsiError> {
        if !self.initialized {
            return Err(DsiError::NotInitialized);
        }
        if !config.validate() {
            return Err(DsiError::InvalidConfig);
        }
        let handle = self.next_handle;
        self.next_handle = self.next_handle.wrapping_add(1).max(1);
        self.sessions.push(DsiCallSession {
            handle,
            config,
            device_name,
            ifindex: 0,
            mtu: 0,
            last_event: DsiNetEvent::Invalid,
            ip_addr: None,
            active: false,
        });
        Ok(handle)
    }

    /// Validate and apply a parameter update to an existing handle (`dsi_set_data_call_param`).
    pub fn set_data_call_param(
        &mut self,
        handle: u32,
        param_id: i32,
        num_val: i32,
        buf: &[u8],
    ) -> Result<(), DsiError> {
        if !self.initialized {
            return Err(DsiError::NotInitialized);
        }
        if !validate_dsi_param(param_id, num_val, buf.len()) {
            return Err(DsiError::InvalidParam);
        }
        let session = self
            .sessions
            .iter_mut()
            .find(|s| s.handle == handle)
            .ok_or(DsiError::InvalidHandle)?;

        let id = DsiCallParamId::from_raw(param_id).ok_or(DsiError::InvalidParam)?;
        match id {
            DsiCallParamId::TechPref => session.config.tech_pref = num_val,
            DsiCallParamId::UmtsProfileIdx => session.config.umts_profile_idx = Some(num_val),
            DsiCallParamId::CdmaProfileIdx => session.config.cdma_profile_idx = Some(num_val),
            DsiCallParamId::ApnName => {
                let s = str::from_utf8(buf).map_err(|_| DsiError::InvalidParam)?;
                session.config.apn_name = String::from(s);
            }
            DsiCallParamId::Username => {
                let s = str::from_utf8(buf).map_err(|_| DsiError::InvalidParam)?;
                session.config.username = Some(String::from(s));
            }
            DsiCallParamId::Password => {
                let s = str::from_utf8(buf).map_err(|_| DsiError::InvalidParam)?;
                session.config.password = Some(String::from(s));
            }
            DsiCallParamId::AuthPref => session.config.auth_pref = num_val,
            DsiCallParamId::IpVersion => session.config.ip_version = num_val,
            DsiCallParamId::ExtTechPref => session.config.ext_tech_pref = Some(num_val),
            DsiCallParamId::PcsfAddrUsingPco => {
                session.config.pcsf_addr_using_pco = Some(num_val);
            }
            DsiCallParamId::CallType => session.config.call_type = Some(num_val),
            DsiCallParamId::DisallowRoaming => session.config.disallow_roaming = num_val != 0,
            DsiCallParamId::ApnType => session.config.apn_type = Some(num_val),
            DsiCallParamId::BringupMode => session.config.bringup_mode = Some(num_val),
            DsiCallParamId::PduId => session.config.pdu_id = Some(num_val),
            DsiCallParamId::PduType => session.config.pdu_type = Some(num_val),
            DsiCallParamId::SscMode => session.config.ssc_mode = Some(num_val),
            DsiCallParamId::Snssai => session.config.snssai = Some(buf.to_vec()),
            DsiCallParamId::AppId => session.config.app_id = Some(buf.to_vec()),
            DsiCallParamId::RouteSelection => session.config.route_selection = Some(num_val),
        }
        Ok(())
    }

    /// Start a data call (`dsi_start_data_call`).
    ///
    /// Applies IPv6 MTU clamping and, in `DsiBackendMode::PureOssNetlink`, returns
    /// the ready-to-send `RTM_SETLINK` Netlink message bringing `ifindex` UP.
    pub fn start_data_call(
        &mut self,
        handle: u32,
        ifindex: u32,
        requested_mtu: u32,
    ) -> Result<Option<Vec<u8>>, DsiError> {
        if !self.initialized {
            return Err(DsiError::NotInitialized);
        }
        if self.mode == DsiBackendMode::PureOssNetlink && ifindex == 0 {
            return Err(DsiError::InvalidIfIndex);
        }
        let seq = self.next_seq();
        let mode = self.mode;
        let session = self
            .sessions
            .iter_mut()
            .find(|s| s.handle == handle)
            .ok_or(DsiError::InvalidHandle)?;

        let effective_mtu = clamp_mtu(requested_mtu, session.config.uses_ipv6());
        session.ifindex = ifindex;
        session.mtu = effective_mtu;
        session.active = true;

        if mode == DsiBackendMode::PureOssNetlink {
            Ok(Some(build_rtm_setlink_up(ifindex, effective_mtu, seq)))
        } else {
            Ok(None)
        }
    }

    /// Stop an active data call (`dsi_stop_data_call`).
    ///
    /// In `DsiBackendMode::PureOssNetlink`, returns an `RTM_SETLINK` message
    /// bringing the interface DOWN.
    pub fn stop_data_call(&mut self, handle: u32) -> Result<Option<Vec<u8>>, DsiError> {
        if !self.initialized {
            return Err(DsiError::NotInitialized);
        }
        let seq = self.next_seq();
        let mode = self.mode;
        let session = self
            .sessions
            .iter_mut()
            .find(|s| s.handle == handle)
            .ok_or(DsiError::InvalidHandle)?;

        session.active = false;
        session.last_event = DsiNetEvent::NetNoNet;

        if mode == DsiBackendMode::PureOssNetlink && session.ifindex > 0 {
            Ok(Some(build_rtm_setlink_down(session.ifindex, seq)))
        } else {
            Ok(None)
        }
    }

    /// Dispatch a raw `dsi_net_evt_t` callback into the tracked session.
    pub fn handle_net_event(
        &mut self,
        handle: u32,
        raw_evt: i32,
        raw_addr_info: Option<&[u8]>,
        new_mtu: Option<u32>,
    ) -> Result<DsiNetEvent, DsiError> {
        if !self.initialized {
            return Err(DsiError::NotInitialized);
        }
        let session = self
            .sessions
            .iter_mut()
            .find(|s| s.handle == handle)
            .ok_or(DsiError::InvalidHandle)?;

        let evt = DsiNetEvent::from_raw(raw_evt);
        session.last_event = evt;

        match evt {
            DsiNetEvent::NetIsConn
            | DsiNetEvent::WdsConnected
            | DsiNetEvent::NewAddr
            | DsiNetEvent::NetReconfigured
            | DsiNetEvent::PartialConn => {
                session.active = true;
                if let Some(raw) = raw_addr_info {
                    if let Some(parsed) = parse_dsi_addr_info(raw) {
                        session.ip_addr = Some(parsed);
                    }
                }
            }
            DsiNetEvent::NewMtu => {
                if let Some(mtu) = new_mtu {
                    let is_v6 = session.config.uses_ipv6()
                        || session.ip_addr.map(|a| a.is_ipv6()).unwrap_or(false);
                    session.mtu = clamp_mtu(mtu, is_v6);
                }
            }
            DsiNetEvent::DelAddr => {
                session.ip_addr = None;
            }
            DsiNetEvent::NetNoNet => {
                session.active = false;
                session.ip_addr = None;
            }
            _ => {}
        }

        Ok(evt)
    }

    /// Release a previously allocated handle (`dsi_rel_data_srvc_hndl`).
    pub fn release_data_srvc_hndl(&mut self, handle: u32) -> Result<(), DsiError> {
        if !self.initialized {
            return Err(DsiError::NotInitialized);
        }
        let pos = self
            .sessions
            .iter()
            .position(|s| s.handle == handle)
            .ok_or(DsiError::InvalidHandle)?;
        self.sessions.swap_remove(pos);
        Ok(())
    }

    /// Look up a read-only view of a tracked session.
    pub fn session(&self, handle: u32) -> Option<&DsiCallSession> {
        self.sessions.iter().find(|s| s.handle == handle)
    }

    fn next_seq(&mut self) -> u32 {
        let seq = self.netlink_seq;
        self.netlink_seq = self.netlink_seq.wrapping_add(1).max(1);
        seq
    }
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::collections::BTreeSet;
    use alloc::format;

    fn write_sockaddr_v4(buf: &mut [u8], offset: usize, ip: [u8; 4]) {
        buf[offset] = 1; // valid_addr = 1
        let sa = offset + 8;
        buf[sa..sa + 2].copy_from_slice(&AF_INET.to_le_bytes());
        buf[sa + 4..sa + 8].copy_from_slice(&ip);
    }

    fn write_sockaddr_v6(buf: &mut [u8], offset: usize, ip: [u8; 16]) {
        buf[offset] = 1; // valid_addr = 1
        let sa = offset + 8;
        buf[sa..sa + 2].copy_from_slice(&AF_INET6.to_le_bytes());
        buf[sa + 8..sa + 24].copy_from_slice(&ip);
    }

    #[test]
    fn test_dsi_net_event_mapping_all_14_values() {
        let cases = [
            (0, DsiNetEvent::Invalid),
            (1, DsiNetEvent::NetIsConn),
            (2, DsiNetEvent::NetNoNet),
            (3, DsiNetEvent::PhyslinkDown),
            (4, DsiNetEvent::PhyslinkUp),
            (5, DsiNetEvent::NetReconfigured),
            (6, DsiNetEvent::QosStatus),
            (7, DsiNetEvent::NewAddr),
            (8, DsiNetEvent::DelAddr),
            (9, DsiNetEvent::PartialConn),
            (17, DsiNetEvent::Handoff),
            (18, DsiNetEvent::WdsConnected),
            (19, DsiNetEvent::NewMtu),
            (30, DsiNetEvent::ErrCallExists),
        ];

        for &(raw, expected) in &cases {
            let parsed = DsiNetEvent::from_raw(raw);
            assert_eq!(parsed, expected);
            assert_eq!(parsed.as_raw(), raw);
            assert!(!parsed.as_str().is_empty());
        }

        // Unmapped gaps & negative values must map to Invalid.
        for unknown in [-1, 10, 16, 20, 29, 31, i32::MAX, i32::MIN] {
            assert_eq!(DsiNetEvent::from_raw(unknown), DsiNetEvent::Invalid);
        }

        assert!(DsiNetEvent::NetIsConn.is_connected_event());
        assert!(DsiNetEvent::WdsConnected.is_connected_event());
        assert!(!DsiNetEvent::NetNoNet.is_connected_event());
        assert!(!DsiNetEvent::ErrCallExists.is_connected_event());
    }

    #[test]
    fn test_dsi_call_param_ids_and_validation() {
        // All 20 IDs 1..=20 round-trip cleanly.
        for id in 1..=20 {
            let parsed = DsiCallParamId::from_raw(id).expect("valid param id");
            assert_eq!(parsed.as_raw(), id);
        }
        assert!(DsiCallParamId::from_raw(0).is_none());
        assert!(DsiCallParamId::from_raw(21).is_none());
        assert!(DsiCallParamId::from_raw(-5).is_none());

        // APN validation
        assert!(validate_dsi_param(DSI_CALL_INFO_APN_NAME, 0, 8));
        assert!(!validate_dsi_param(DSI_CALL_INFO_APN_NAME, 0, 0));
        assert!(!validate_dsi_param(
            DSI_CALL_INFO_APN_NAME,
            0,
            DSI_MAX_APN_LEN + 1
        ));

        // IP version validation
        assert!(validate_dsi_param(
            DSI_CALL_INFO_IP_VERSION,
            DSI_IP_VERSION_4,
            0
        ));
        assert!(validate_dsi_param(
            DSI_CALL_INFO_IP_VERSION,
            DSI_IP_VERSION_6,
            0
        ));
        assert!(validate_dsi_param(
            DSI_CALL_INFO_IP_VERSION,
            DSI_IP_VERSION_4_6,
            0
        ));
        assert!(!validate_dsi_param(DSI_CALL_INFO_IP_VERSION, 99, 0));
        assert!(!validate_dsi_param(
            DSI_CALL_INFO_IP_VERSION,
            DSI_IP_VERSION_4,
            4
        ));

        // Auth, roaming, SSC, PDU ID, SNSSAI, AppId
        assert!(validate_dsi_param(DSI_CALL_INFO_AUTH_PREF, 3, 0));
        assert!(!validate_dsi_param(DSI_CALL_INFO_AUTH_PREF, 4, 0));
        assert!(validate_dsi_param(DSI_CALL_INFO_DISALLOW_ROAMING, 1, 0));
        assert!(!validate_dsi_param(DSI_CALL_INFO_DISALLOW_ROAMING, 2, 0));
        assert!(validate_dsi_param(DSI_CALL_INFO_PDU_ID, 255, 0));
        assert!(!validate_dsi_param(DSI_CALL_INFO_PDU_ID, 256, 0));
        assert!(validate_dsi_param(DSI_CALL_INFO_SSC_MODE, 3, 0));
        assert!(!validate_dsi_param(DSI_CALL_INFO_SSC_MODE, 4, 0));
        assert!(validate_dsi_param(DSI_CALL_INFO_SNSSAI, 0, 4));
        assert!(!validate_dsi_param(DSI_CALL_INFO_SNSSAI, 0, 0));
        assert!(validate_dsi_param(DSI_CALL_INFO_APP_ID, 0, 16));
        assert!(!validate_dsi_param(DSI_CALL_INFO_APP_ID, 0, 0));
        assert!(!validate_dsi_param(0, 0, 0));
        assert!(!validate_dsi_param(21, 0, 0));
    }

    #[test]
    fn test_ipv6_mtu_clamping() {
        assert_eq!(IPV6_MIN_MTU, 1280);
        // 0 stays 0 regardless of IP family.
        assert_eq!(clamp_mtu(0, false), 0);
        assert_eq!(clamp_mtu(0, true), 0);
        // Non-zero IPv6 below 1280 is clamped up to 1280.
        assert_eq!(clamp_mtu(1, true), 1280);
        assert_eq!(clamp_mtu(576, true), 1280);
        assert_eq!(clamp_mtu(1279, true), 1280);
        assert_eq!(clamp_mtu(1280, true), 1280);
        assert_eq!(clamp_mtu(1500, true), 1500);
        // IPv4 is not clamped to 1280.
        assert_eq!(clamp_mtu(576, false), 576);
        assert_eq!(clamp_mtu(1420, false), 1420);
    }

    #[test]
    fn test_584_byte_addr_info_parsing_ipv4_and_ipv6() {
        assert_eq!(size_of::<DsiAddrInfoRaw>(), 584);
        assert_eq!(size_of::<DsiAddrRaw>(), 136);

        // Short buffer rejected.
        assert!(parse_dsi_addr_info(&[0u8; 583]).is_none());

        // All-zero 584-byte buffer rejected (valid_addr == 0).
        assert!(parse_dsi_addr_info(&[0u8; 584]).is_none());

        // IPv4 payload with gateway and primary/secondary DNS.
        let mut raw_v4 = [0u8; DSI_ADDR_INFO_SIZE];
        write_sockaddr_v4(&mut raw_v4, 0, [10, 42, 0, 15]);
        raw_v4[136..140].copy_from_slice(&24u32.to_le_bytes());
        write_sockaddr_v4(&mut raw_v4, 144, [10, 42, 0, 1]);
        raw_v4[280..284].copy_from_slice(&24u32.to_le_bytes());
        write_sockaddr_v4(&mut raw_v4, 288, [8, 8, 8, 8]);
        write_sockaddr_v4(&mut raw_v4, 424, [1, 1, 1, 1]);
        raw_v4[560..564].copy_from_slice(&3600u32.to_le_bytes());
        raw_v4[564..568].copy_from_slice(&1800u32.to_le_bytes());

        let parsed_v4 = parse_dsi_addr_info(&raw_v4).expect("valid v4 addr info");
        assert_eq!(parsed_v4.iface, IpAddrBytes::V4([10, 42, 0, 15]));
        assert!(!parsed_v4.is_ipv6());
        assert_eq!(parsed_v4.iface_mask, 24);
        assert_eq!(parsed_v4.gateway, Some(IpAddrBytes::V4([10, 42, 0, 1])));
        assert_eq!(parsed_v4.gateway_mask, 24);
        assert_eq!(parsed_v4.dns_primary, Some(IpAddrBytes::V4([8, 8, 8, 8])));
        assert_eq!(
            parsed_v4.dns_secondary,
            Some(IpAddrBytes::V4([1, 1, 1, 1]))
        );
        assert_eq!(parsed_v4.valid_lft, 3600);
        assert_eq!(parsed_v4.preferred_lft, 1800);
        assert_eq!(format!("{}", parsed_v4.iface), "10.42.0.15");

        // IPv6 payload with primary DNS only.
        let mut raw_v6 = [0u8; DSI_ADDR_INFO_SIZE];
        let v6_iface = [
            0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x01,
        ];
        let v6_dns = [
            0x20, 0x01, 0x48, 0x60, 0x48, 0x60, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x88, 0x88,
        ];
        write_sockaddr_v6(&mut raw_v6, 0, v6_iface);
        raw_v6[136..140].copy_from_slice(&64u32.to_le_bytes());
        write_sockaddr_v6(&mut raw_v6, 288, v6_dns);

        let parsed_v6 = parse_dsi_addr_info(&raw_v6).expect("valid v6 addr info");
        assert_eq!(parsed_v6.iface, IpAddrBytes::V6(v6_iface));
        assert!(parsed_v6.is_ipv6());
        assert_eq!(parsed_v6.iface_mask, 64);
        assert_eq!(parsed_v6.gateway, None);
        assert_eq!(parsed_v6.dns_primary, Some(IpAddrBytes::V6(v6_dns)));
        assert_eq!(parsed_v6.dns_secondary, None);

        // Unknown socket family rejected.
        let mut bad_family = [0u8; DSI_ADDR_INFO_SIZE];
        bad_family[0] = 1;
        bad_family[8..10].copy_from_slice(&99u16.to_le_bytes());
        assert!(parse_dsi_addr_info(&bad_family).is_none());
    }

    #[test]
    fn test_dsi_device_name_truncation_and_nul_termination() {
        let normal = DsiDeviceName::from_str_truncated("rmnet_data0");
        assert_eq!(normal.as_str(), "rmnet_data0");
        assert_eq!(normal.as_bytes(), b"rmnet_data0");
        assert_eq!(normal.as_raw()[11], 0);
        assert_eq!(normal.as_raw()[16], 0);
        assert!(normal.is_rmnet());
        assert!(!normal.is_empty());

        // Exact 16-byte fit keeps byte 16 NUL.
        let exact16 = DsiDeviceName::from_str_truncated("rmnet_data_12345");
        assert_eq!(exact16.as_str(), "rmnet_data_12345");
        assert_eq!(exact16.as_bytes().len(), 16);
        assert_eq!(exact16.as_raw()[16], 0);

        // Overlong name (>16 bytes) truncates cleanly to 16 bytes + NUL.
        let long = DsiDeviceName::from_str_truncated("rmnet_data_0123456789_extra");
        assert_eq!(long.as_str(), "rmnet_data_01234");
        assert_eq!(long.as_bytes().len(), 16);
        assert_eq!(long.as_raw()[16], 0);

        // Embedded NUL stops copy early.
        let embedded = DsiDeviceName::from_bytes(b"rmnet_data2\0junk");
        assert_eq!(embedded.as_str(), "rmnet_data2");
        assert_eq!(embedded.as_raw()[12], 0);

        let empty = DsiDeviceName::empty();
        assert!(empty.is_empty());
        assert!(!empty.is_rmnet());
        assert_eq!(empty.as_str(), "");
    }

    #[test]
    fn test_netlink_rtm_setlink_packet_layout() {
        // Case 1: UP with MTU = 1420 -> 16 (nlmsghdr) + 16 (ifinfomsg) + 8 (IFLA_MTU) = 40 bytes.
        let pkt = build_rtm_setlink_up(7, 1420, 42);
        assert_eq!(pkt.len(), 40);

        // nlmsghdr
        assert_eq!(u32::from_ne_bytes(pkt[0..4].try_into().unwrap()), 40);
        assert_eq!(
            u16::from_ne_bytes(pkt[4..6].try_into().unwrap()),
            RTM_SETLINK
        );
        assert_eq!(
            u16::from_ne_bytes(pkt[6..8].try_into().unwrap()),
            NLM_F_REQUEST | NLM_F_ACK
        );
        assert_eq!(u32::from_ne_bytes(pkt[8..12].try_into().unwrap()), 42);
        assert_eq!(u32::from_ne_bytes(pkt[12..16].try_into().unwrap()), 0);

        // ifinfomsg
        assert_eq!(pkt[16], AF_UNSPEC as u8);
        assert_eq!(pkt[17], 0);
        assert_eq!(u16::from_ne_bytes(pkt[18..20].try_into().unwrap()), 0);
        assert_eq!(i32::from_ne_bytes(pkt[20..24].try_into().unwrap()), 7);
        assert_eq!(u32::from_ne_bytes(pkt[24..28].try_into().unwrap()), IFF_UP);
        assert_eq!(u32::from_ne_bytes(pkt[28..32].try_into().unwrap()), IFF_UP);

        // rtattr IFLA_MTU
        assert_eq!(u16::from_ne_bytes(pkt[32..34].try_into().unwrap()), 8);
        assert_eq!(
            u16::from_ne_bytes(pkt[34..36].try_into().unwrap()),
            IFLA_MTU
        );
        assert_eq!(u32::from_ne_bytes(pkt[36..40].try_into().unwrap()), 1420);

        // Case 2: UP with MTU = 0 -> 32 bytes (no IFLA_MTU attribute).
        let pkt_no_mtu = build_rtm_setlink_up(9, 0, 99);
        assert_eq!(pkt_no_mtu.len(), 32);
        assert_eq!(u32::from_ne_bytes(pkt_no_mtu[0..4].try_into().unwrap()), 32);
        assert_eq!(
            i32::from_ne_bytes(pkt_no_mtu[20..24].try_into().unwrap()),
            9
        );
        assert_eq!(
            u32::from_ne_bytes(pkt_no_mtu[24..28].try_into().unwrap()),
            IFF_UP
        );

        // Case 3: DOWN -> 32 bytes, ifi_flags = 0, ifi_change = IFF_UP.
        let pkt_down = build_rtm_setlink_down(7, 100);
        assert_eq!(pkt_down.len(), 32);
        assert_eq!(u32::from_ne_bytes(pkt_down[24..28].try_into().unwrap()), 0);
        assert_eq!(
            u32::from_ne_bytes(pkt_down[28..32].try_into().unwrap()),
            IFF_UP
        );
    }

    #[test]
    fn test_required_symbols_table() {
        assert_eq!(DSI_REQUIRED_SYMBOLS.len(), 26);
        let mut unique = BTreeSet::new();
        for sym in DSI_REQUIRED_SYMBOLS {
            assert!(sym.starts_with("dsi_"), "unexpected symbol: {}", sym);
            assert!(unique.insert(sym), "duplicate symbol: {}", sym);
        }
        assert_eq!(unique.len(), 26);
    }

    #[test]
    fn test_dsi_wrapper_pure_oss_lifecycle() {
        let mut dsi = DsiWrapper::new(DsiBackendMode::PureOssNetlink);
        assert!(!dsi.is_initialized());
        assert_eq!(
            dsi.get_data_srvc_hndl(
                DsiCallConfig::new("internet", DSI_IP_VERSION_4_6),
                DsiDeviceName::from_str_truncated("rmnet_data0"),
            ),
            Err(DsiError::NotInitialized)
        );

        dsi.init().expect("init");
        assert!(dsi.is_initialized());

        let hndl = dsi
            .get_data_srvc_hndl(
                DsiCallConfig::new("internet", DSI_IP_VERSION_4_6),
                DsiDeviceName::from_str_truncated("rmnet_data0"),
            )
            .expect("handle");

        dsi.set_data_call_param(hndl, DSI_CALL_INFO_DISALLOW_ROAMING, 1, &[])
            .expect("set disallow roaming");

        // Requesting an undersized MTU (1000) on IPv4v6 must clamp to 1280 in the Netlink packet.
        let nl_up = dsi
            .start_data_call(hndl, 12, 1000)
            .expect("start_data_call")
            .expect("netlink packet");
        assert_eq!(nl_up.len(), 40);
        assert_eq!(
            u32::from_ne_bytes(nl_up[36..40].try_into().unwrap()),
            IPV6_MIN_MTU
        );
        assert_eq!(dsi.session(hndl).unwrap().mtu, IPV6_MIN_MTU);

        // Simulate NetIsConn with a 584-byte IPv4 address block.
        let mut addr_buf = [0u8; DSI_ADDR_INFO_SIZE];
        write_sockaddr_v4(&mut addr_buf, 0, [10, 0, 0, 2]);
        let evt = dsi
            .handle_net_event(hndl, 1, Some(&addr_buf), None)
            .expect("event");
        assert_eq!(evt, DsiNetEvent::NetIsConn);
        assert_eq!(
            dsi.session(hndl).unwrap().ip_addr.unwrap().iface,
            IpAddrBytes::V4([10, 0, 0, 2])
        );

        // Stop call produces DOWN packet.
        let nl_down = dsi
            .stop_data_call(hndl)
            .expect("stop_data_call")
            .expect("down packet");
        assert_eq!(nl_down.len(), 32);
        assert_eq!(u32::from_ne_bytes(nl_down[24..28].try_into().unwrap()), 0);

        dsi.release_data_srvc_hndl(hndl).expect("release handle");
        assert!(dsi.session(hndl).is_none());
        dsi.release();
        assert!(!dsi.is_initialized());
    }
}
