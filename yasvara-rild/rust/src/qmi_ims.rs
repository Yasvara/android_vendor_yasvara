//! Qualcomm QMI IMS codecs & DSDS per-slot state engine (`no_std` + `alloc`).
//!
//! Implements standard little-endian QMI wire encoders/decoders and state
//! transitions for open-source VoLTE / ViLTE / SMSoIP / UT over QRTR:
//! - `QMI_IMSS` (`0x0012` / 18): IMS Settings Service (`SET/GET_IMS_SERVICE_ENABLE_CONFIG`,
//!   `GET_IMS_SIP_CONFIG`, `GET_IMS_REG_MGR_CONFIG`, `BIND_SUBSCRIPTION`).
//! - `QMI_IMSP` (`0x001F` / 31): IMS Presence Service.
//! - `QMI_IMSA` (`0x0021` / 33): IMS Application Service (`IND_REGISTER`,
//!   `GET_REGISTRATION_STATUS`, `GET_SERVICE_STATUS`, `BIND_SUBSCRIPTION`,
//!   `REGISTRATION_STATUS_IND`, `SERVICE_STATUS_IND`, `PDP_STATUS_IND`).
//! - `QMI_IMS_DCM` (`0x0302` / 770): IMS Data Connection Manager (`PDP_ACTIVATE`,
//!   `PDP_DEACTIVATE`, `PDP_GET_IP_ADDR`) for the `"ims"` PDN.
//! - DSDS per-slot `ImsModemState` and `DsdsImsState` tracking registration,
//!   VoLTE/ViLTE/SMSoIP/UT availability, P-CSCF IPv4/IPv6 addresses, and IMS
//!   PDN lifecycle.

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::qmi_codecs::{
    find_tlv, parse_qmi_result, QmiHeader, TlvBuilder, TlvIter, QMI_CTRL_IND, QMI_CTRL_RESP,
    QMI_HDR_LEN, QMI_RESULT_SUCCESS,
};

// ---------------------------------------------------------------------------
// QMI IMS Service IDs & Message IDs (Ghidra-verified SM8735 / onyx)
// ---------------------------------------------------------------------------

/// QMI IMS Settings Service (`QMI_IMSS`, 18, IDL v1.110).
pub const QMI_SVC_IMSS: u16 = 0x0012;
/// QMI IMS Presence Service (`QMI_IMSP`, 31, IDL v1.0).
pub const QMI_SVC_IMSP: u16 = 0x001F;
/// QMI IMS Application Service (`QMI_IMSA`, 33, IDL v1.49).
pub const QMI_SVC_IMSA: u16 = 0x0021;
/// QMI IMS Data Connection Manager Service (`QMI_IMS_DCM`, 770, IDL v1.22, AP CSI server).
pub const QMI_SVC_IMS_DCM: u16 = 0x0302;

// Message IDs — QMI_IMSS (0x0012)
pub const QMI_IMSS_GET_SUPPORTED_MSGS: u16 = 0x001E;
pub const QMI_IMSS_SET_IMS_SIP_CONFIG: u16 = 0x0020;
pub const QMI_IMSS_SET_IMS_REG_MGR_CONFIG: u16 = 0x0021;
pub const QMI_IMSS_GET_IMS_SIP_CONFIG: u16 = 0x0025;
pub const QMI_IMSS_GET_IMS_REG_MGR_CONFIG: u16 = 0x0026;
pub const QMI_IMSS_REG_IND: u16 = 0x002A;
pub const QMI_IMSS_SET_IMS_SERVICE_ENABLE_CONFIG: u16 = 0x008F;
pub const QMI_IMSS_GET_IMS_SERVICE_ENABLE_CONFIG: u16 = 0x0090;
pub const QMI_IMSS_IMS_SERVICE_ENABLE_CONFIG_IND: u16 = 0x0091;
pub const QMI_IMSS_BIND_SUBSCRIPTION: u16 = 0x0098;
pub const QMI_IMSS_GET_BIND_SUBSCRIPTION: u16 = 0x009A;

// Message IDs — QMI_IMSA (0x0021)
pub const QMI_IMSA_GET_REGISTRATION_STATUS: u16 = 0x0020;
pub const QMI_IMSA_GET_SERVICE_STATUS: u16 = 0x0021;
pub const QMI_IMSA_IND_REGISTER: u16 = 0x0022;
pub const QMI_IMSA_REGISTRATION_STATUS_IND: u16 = 0x0023;
pub const QMI_IMSA_SERVICE_STATUS_IND: u16 = 0x0024;
pub const QMI_IMSA_RAT_HANDOVER_STATUS_IND: u16 = 0x0025;
pub const QMI_IMSA_PDP_STATUS_IND: u16 = 0x0026;
pub const QMI_IMSA_GET_PDP_STATUS: u16 = 0x0028;
pub const QMI_IMSA_BIND_SUBSCRIPTION: u16 = 0x0033;
pub const QMI_IMSA_GET_BIND_SUBSCRIPTION: u16 = 0x0034;

// Message IDs — QMI_IMS_DCM (0x0302)
pub const QMI_IMS_DCM_PDP_ACTIVATE: u16 = 0x0020;
pub const QMI_IMS_DCM_PDP_DEACTIVATE: u16 = 0x0021;
pub const QMI_IMS_DCM_PDP_GET_IP_ADDR: u16 = 0x0022;

/// Default 3GPP IMS APN name.
pub const IMS_DEFAULT_APN: &str = "ims";

/// Maximum DSDS SIM slots tracked by `DsdsImsState`.
pub const MAX_IMS_SLOTS: usize = 2;

// ---------------------------------------------------------------------------
// Internal Little-Endian & Frame Helpers
// ---------------------------------------------------------------------------

#[inline]
fn read_u8(buf: &[u8], off: usize) -> Option<u8> {
    buf.get(off).copied()
}

#[inline]
fn read_u16_le(buf: &[u8], off: usize) -> Option<u16> {
    let s = buf.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

#[inline]
fn read_u32_le(buf: &[u8], off: usize) -> Option<u32> {
    let s = buf.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

#[inline]
fn decode_utf8_trimmed(bytes: &[u8]) -> String {
    let trimmed = match bytes.iter().position(|&b| b == 0) {
        Some(pos) => &bytes[..pos],
        None => bytes,
    };
    String::from_utf8_lossy(trimmed).into_owned()
}

#[inline]
fn result_ok_or_absent(payload: &[u8]) -> bool {
    match parse_qmi_result(payload) {
        Some((res, _)) => res == QMI_RESULT_SUCCESS,
        None => true,
    }
}

/// Split a complete QMI service frame into `(QmiHeader, tlv_payload)`.
#[inline]
pub fn decode_ims_frame(frame: &[u8]) -> Option<(QmiHeader, &[u8])> {
    let hdr = QmiHeader::decode(frame)?;
    let end = QMI_HDR_LEN.checked_add(hdr.tlv_len as usize)?;
    if frame.len() < end {
        return None;
    }
    Some((hdr, &frame[QMI_HDR_LEN..end]))
}

/// Parse an IPv4 dotted-quad ASCII literal into `[u8; 4]` (no `std::net` required).
pub fn parse_ipv4_str(s: &str) -> Option<[u8; 4]> {
    let mut out = [0u8; 4];
    let mut idx = 0usize;
    for part in s.trim().split('.') {
        if idx >= 4 || part.is_empty() {
            return None;
        }
        out[idx] = part.parse::<u8>().ok()?;
        idx += 1;
    }
    if idx == 4 {
        Some(out)
    } else {
        None
    }
}

/// Parse an IPv6 hexadecimal literal (with optional `::` compression and optional
/// enclosing `[...]` brackets) into `[u8; 16]` (no `std::net` required).
pub fn parse_ipv6_str(s: &str) -> Option<[u8; 16]> {
    let trimmed = s.trim();
    let body = trimmed
        .strip_prefix('[')
        .and_then(|v| v.strip_suffix(']'))
        .unwrap_or(trimmed);
    if body.is_empty() {
        return None;
    }

    let mut groups = [0u16; 8];
    if let Some(split_pos) = body.find("::") {
        let head = &body[..split_pos];
        let tail = &body[split_pos + 2..];
        if tail.contains("::") {
            return None;
        }

        let mut head_vals = [0u16; 8];
        let mut head_len = 0usize;
        if !head.is_empty() {
            for part in head.split(':') {
                if head_len >= 8 || part.is_empty() || part.len() > 4 {
                    return None;
                }
                head_vals[head_len] = u16::from_str_radix(part, 16).ok()?;
                head_len += 1;
            }
        }

        let mut tail_vals = [0u16; 8];
        let mut tail_len = 0usize;
        if !tail.is_empty() {
            for part in tail.split(':') {
                if tail_len >= 8 || part.is_empty() || part.len() > 4 {
                    return None;
                }
                tail_vals[tail_len] = u16::from_str_radix(part, 16).ok()?;
                tail_len += 1;
            }
        }

        if head_len + tail_len > 8 {
            return None;
        }
        groups[..head_len].copy_from_slice(&head_vals[..head_len]);
        let tail_start = 8 - tail_len;
        groups[tail_start..].copy_from_slice(&tail_vals[..tail_len]);
    } else {
        let mut idx = 0usize;
        for part in body.split(':') {
            if idx >= 8 || part.is_empty() || part.len() > 4 {
                return None;
            }
            groups[idx] = u16::from_str_radix(part, 16).ok()?;
            idx += 1;
        }
        if idx != 8 {
            return None;
        }
    }

    let mut out = [0u8; 16];
    for (i, g) in groups.iter().enumerate() {
        let be = g.to_be_bytes();
        out[i * 2] = be[0];
        out[i * 2 + 1] = be[1];
    }
    Some(out)
}

// ---------------------------------------------------------------------------
// Shared IMS Protocol Enums
// ---------------------------------------------------------------------------

/// `QMI_IMSS` settings response status (`ims_settings_rsp_enum_v01`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum ImssSettingsResp {
    #[default]
    NoErr = 0,
    ImsNotReady = 1,
    FileNotAvailable = 2,
    ReadFailed = 3,
    WriteFailed = 4,
    OtherInternalErr = 5,
    Unknown(u8),
}

impl ImssSettingsResp {
    #[inline]
    pub const fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::NoErr,
            1 => Self::ImsNotReady,
            2 => Self::FileNotAvailable,
            3 => Self::ReadFailed,
            4 => Self::WriteFailed,
            5 => Self::OtherInternalErr,
            other => Self::Unknown(other),
        }
    }

    #[inline]
    pub const fn to_u8(self) -> u8 {
        match self {
            Self::NoErr => 0,
            Self::ImsNotReady => 1,
            Self::FileNotAvailable => 2,
            Self::ReadFailed => 3,
            Self::WriteFailed => 4,
            Self::OtherInternalErr => 5,
            Self::Unknown(v) => v,
        }
    }
}

/// Wi-Fi Calling preference (`ims_settings_wfc_preference_enum_v01`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u32)]
pub enum ImsWfcPreference {
    #[default]
    Unknown = 0,
    WifiPreferred = 1,
    WifiOnly = 2,
    CellularPreferred = 3,
    CellularOnly = 4,
}

impl ImsWfcPreference {
    #[inline]
    pub const fn from_u32(v: u32) -> Self {
        match v {
            1 => Self::WifiPreferred,
            2 => Self::WifiOnly,
            3 => Self::CellularPreferred,
            4 => Self::CellularOnly,
            _ => Self::Unknown,
        }
    }

    #[inline]
    pub const fn to_u32(self) -> u32 {
        self as u32
    }
}

/// IMS registration state (`imsa_ims_registration_status_enum_v01`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u32)]
pub enum ImsRegStatus {
    #[default]
    NotRegistered = 0,
    Registering = 1,
    Registered = 2,
    LimitedRegistered = 3,
}

impl ImsRegStatus {
    #[inline]
    pub const fn from_u32(v: u32) -> Self {
        match v {
            1 => Self::Registering,
            2 => Self::Registered,
            3 => Self::LimitedRegistered,
            _ => Self::NotRegistered,
        }
    }

    #[inline]
    pub const fn to_u32(self) -> u32 {
        self as u32
    }

    #[inline]
    pub const fn is_registered(self) -> bool {
        matches!(self, Self::Registered | Self::LimitedRegistered)
    }
}

/// IMS service availability (`imsa_service_status_enum_v01`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u32)]
pub enum ImsServiceStatus {
    #[default]
    NoService = 0,
    LimitedService = 1,
    FullService = 2,
}

impl ImsServiceStatus {
    #[inline]
    pub const fn from_u32(v: u32) -> Self {
        match v {
            1 => Self::LimitedService,
            2 => Self::FullService,
            _ => Self::NoService,
        }
    }

    #[inline]
    pub const fn to_u32(self) -> u32 {
        self as u32
    }

    #[inline]
    pub const fn is_available(self) -> bool {
        matches!(self, Self::LimitedService | Self::FullService)
    }
}

/// IMS transport RAT (`imsa_service_rat_enum_v01`, verified live on SM8735 MPSS):
/// - `0 = IMSA_WLAN_V01`
/// - `1 = IMSA_WWAN_V01` (LTE / NR cellular)
/// - `2 = IMSA_IWLAN_V01`
/// - `3 = IMSA_C_IWLAN_V01` (Cross-SIM)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u32)]
pub enum ImsRatType {
    Wlan = 0,
    Wwan = 1,
    Iwlan = 2,
    CIwlan = 3,
    #[default]
    Unknown = 0xFF,
}

impl ImsRatType {
    #[inline]
    pub const fn from_u32(v: u32) -> Self {
        match v {
            0 => Self::Wlan,
            1 => Self::Wwan,
            2 => Self::Iwlan,
            3 => Self::CIwlan,
            _ => Self::Unknown,
        }
    }

    #[inline]
    pub const fn to_u32(self) -> u32 {
        self as u32
    }
}

/// `QMI_IMS_DCM` APN type (`ims_dcm_apn_type_enum_v01`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u32)]
pub enum ImsDcmApnType {
    Default = 0,
    #[default]
    Ims = 1,
    Emergency = 2,
    Internet = 3,
    Xcap = 4,
}

impl ImsDcmApnType {
    #[inline]
    pub const fn from_u32(v: u32) -> Self {
        match v {
            0 => Self::Default,
            1 => Self::Ims,
            2 => Self::Emergency,
            3 => Self::Internet,
            4 => Self::Xcap,
            _ => Self::Ims,
        }
    }

    #[inline]
    pub const fn to_u32(self) -> u32 {
        self as u32
    }
}

/// `QMI_IMS_DCM` RAT type (`ims_dcm_rat_type_enum_v01`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u32)]
pub enum ImsDcmRatType {
    Ehrpd = 0,
    #[default]
    Lte = 1,
    Iwlan = 2,
    Nr5g = 3,
}

impl ImsDcmRatType {
    #[inline]
    pub const fn from_u32(v: u32) -> Self {
        match v {
            0 => Self::Ehrpd,
            1 => Self::Lte,
            2 => Self::Iwlan,
            3 => Self::Nr5g,
            _ => Self::Lte,
        }
    }

    #[inline]
    pub const fn to_u32(self) -> u32 {
        self as u32
    }
}

/// `QMI_IMS_DCM` IP family (`ims_dcm_ip_family_enum_v01`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u32)]
pub enum ImsIpFamily {
    Ipv4 = 0,
    Ipv6 = 1,
    #[default]
    Ipv4v6 = 2,
}

impl ImsIpFamily {
    #[inline]
    pub const fn from_u32(v: u32) -> Self {
        match v {
            0 => Self::Ipv4,
            1 => Self::Ipv6,
            _ => Self::Ipv4v6,
        }
    }

    #[inline]
    pub const fn to_u32(self) -> u32 {
        self as u32
    }
}

// ---------------------------------------------------------------------------
// QMI_IMSS (0x12) — IMS Settings Service Codecs
// ---------------------------------------------------------------------------

/// `QMI_IMSS` service enable configuration used by
/// `SET_IMS_SERVICE_ENABLE_CONFIG` (`0x0049`) and
/// `GET_IMS_SERVICE_ENABLE_CONFIG` (`0x004A`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ImsServiceEnableConfig {
    /// Master IMS service enable flag.
    pub ims_service_enable: Option<bool>,
    /// VoLTE (Voice over LTE) enabled flag.
    pub volte_enabled: Option<bool>,
    /// ViLTE (Video Telephony over LTE) enabled flag.
    pub vilte_enabled: Option<bool>,
    /// Mobile data enabled flag (required by some carriers for ViLTE/UT).
    pub mobile_data_enabled: Option<bool>,
    /// VoWiFi (Wi-Fi Calling) enabled flag.
    pub wifi_calling_enabled: Option<bool>,
    /// VoWiFi preference (Wi-Fi preferred / cellular preferred / etc.).
    pub wifi_calling_preference: Option<ImsWfcPreference>,
    /// Supplementary Services over UT (XCAP) enabled flag.
    pub ut_enabled: Option<bool>,
    /// SMS over IP (SMSoIP) enabled flag.
    pub smsoip_enabled: Option<bool>,
    /// Wi-Fi Calling roaming enabled flag.
    pub wifi_calling_roam_enabled: Option<bool>,
    /// VoNR (Voice over 5G NR) enabled flag.
    pub vonr_enabled: Option<bool>,
}

impl ImsServiceEnableConfig {
    /// Preset enabling standard OSS VoLTE + ViLTE + SMSoIP + UT.
    #[inline]
    pub const fn full_volte_vilte() -> Self {
        Self {
            ims_service_enable: Some(true),
            volte_enabled: Some(true),
            vilte_enabled: Some(true),
            mobile_data_enabled: Some(true),
            wifi_calling_enabled: Some(false),
            wifi_calling_preference: None,
            ut_enabled: Some(true),
            smsoip_enabled: Some(true),
            wifi_calling_roam_enabled: None,
            vonr_enabled: Some(true),
        }
    }

    /// Merge any `Some(...)` fields from `other` into `self`.
    pub fn merge_from(&mut self, other: &Self) {
        if other.ims_service_enable.is_some() {
            self.ims_service_enable = other.ims_service_enable;
        }
        if other.volte_enabled.is_some() {
            self.volte_enabled = other.volte_enabled;
        }
        if other.vilte_enabled.is_some() {
            self.vilte_enabled = other.vilte_enabled;
        }
        if other.mobile_data_enabled.is_some() {
            self.mobile_data_enabled = other.mobile_data_enabled;
        }
        if other.wifi_calling_enabled.is_some() {
            self.wifi_calling_enabled = other.wifi_calling_enabled;
        }
        if other.wifi_calling_preference.is_some() {
            self.wifi_calling_preference = other.wifi_calling_preference;
        }
        if other.ut_enabled.is_some() {
            self.ut_enabled = other.ut_enabled;
        }
        if other.smsoip_enabled.is_some() {
            self.smsoip_enabled = other.smsoip_enabled;
        }
        if other.wifi_calling_roam_enabled.is_some() {
            self.wifi_calling_roam_enabled = other.wifi_calling_roam_enabled;
        }
        if other.vonr_enabled.is_some() {
            self.vonr_enabled = other.vonr_enabled;
        }
    }
}

/// Decoded response for `IMSS_SET_IMS_SERVICE_ENABLE_CONFIG` (`0x0049`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImssSetServiceEnableResp {
    pub result: u16,
    pub error: u16,
    pub settings_resp: Option<ImssSettingsResp>,
}

/// Decoded response for `IMSS_GET_IMS_SERVICE_ENABLE_CONFIG` (`0x004A`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ImssGetServiceEnableResp {
    pub settings_resp: Option<ImssSettingsResp>,
    pub config: ImsServiceEnableConfig,
}

/// Decoded `IMSS_GET_IMS_SIP_CONFIG` (`0x0024`) response.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ImsSipConfig {
    pub settings_resp: Option<ImssSettingsResp>,
    /// TLV `0x11`: Local SIP port (typically `5060`).
    pub sip_port: Option<u16>,
    /// TLV `0x12`: SIP registration timer in seconds.
    pub timer_sip_reg: Option<u32>,
    /// TLV `0x13`: SIP SUBSCRIBE timer in seconds.
    pub subscribe_timer: Option<u32>,
    /// TLV `0x14`: SIP timer T1 in milliseconds.
    pub timer_t1: Option<u32>,
    /// TLV `0x15`: SIP timer T2 in milliseconds.
    pub timer_t2: Option<u32>,
    /// TLV `0x16`: SIP timer TF in milliseconds.
    pub timer_tf: Option<u32>,
    /// TLV `0x17`: SigComp compression enabled.
    pub sigcomp_enabled: Option<bool>,
    /// TLV `0x18`: SIP keepalive enabled.
    pub keepalive_enabled: Option<bool>,
    /// TLV `0x19`: NAT rport enabled.
    pub nat_rport_enabled: Option<bool>,
}

/// Decoded `IMSS_GET_IMS_REG_MGR_CONFIG` (`0x0022`) response.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ImsRegMgrConfig {
    pub settings_resp: Option<ImssSettingsResp>,
    /// TLV `0x11`: P-CSCF port (typically `5060`).
    pub pcscf_port: Option<u16>,
    /// TLV `0x12`: Primary CSCF address / FQDN string.
    pub primary_cscf: Option<String>,
    /// TLV `0x13`: IMS test mode flag.
    pub ims_test_mode: Option<bool>,
}

/// Encode `QMI_IMSS_BIND_SUBSCRIPTION` (`0x0098`) request.
///
/// `subscription_type`: `0` = PRIMARY (slot 0), `1` = SECONDARY (slot 1), `2` = TERTIARY.
pub fn encode_imss_bind_subscription(txn: u16, subscription_type: u32) -> Vec<u8> {
    let mut b = TlvBuilder::new_request(txn, QMI_IMSS_BIND_SUBSCRIPTION, 8);
    b.push_u32(0x01, subscription_type);
    b.finish()
}

/// Encode `QMI_IMSS_REG_IND` (`0x002A`) request to subscribe to modem-initiated
/// `IMS_SERVICE_ENABLE_CONFIG_IND` (`0x0091`) updates.
pub fn encode_imss_reg_ind(txn: u16) -> Vec<u8> {
    let mut b = TlvBuilder::new_request(txn, QMI_IMSS_REG_IND, 16);
    b.push_u8(0x10, 1); // reg_service_enable_config_ind = true
    b.finish()
}

/// Encode `QMI_IMSS_SET_IMS_SERVICE_ENABLE_CONFIG` (`0x008F`, SM8735 IDL v1.110) request.
pub fn encode_imss_set_service_enable_config(txn: u16, cfg: &ImsServiceEnableConfig) -> Vec<u8> {
    let mut b = TlvBuilder::new_request(txn, QMI_IMSS_SET_IMS_SERVICE_ENABLE_CONFIG, 48);
    if let Some(v) = cfg.volte_enabled {
        b.push_u8(0x10, u8::from(v));
    }
    if let Some(v) = cfg.vilte_enabled {
        b.push_u8(0x11, u8::from(v));
    }
    if let Some(v) = cfg.mobile_data_enabled {
        b.push_u8(0x12, u8::from(v));
    }
    if let Some(v) = cfg.wifi_calling_enabled {
        b.push_u8(0x14, u8::from(v));
    }
    if let Some(pref) = cfg.wifi_calling_preference {
        b.push_u32(0x15, pref.to_u32());
    }
    if let Some(v) = cfg.wifi_calling_roam_enabled {
        b.push_u8(0x16, u8::from(v));
    }
    if let Some(v) = cfg.ims_service_enable {
        b.push_u8(0x18, u8::from(v));
    }
    if let Some(v) = cfg.ut_enabled {
        b.push_u8(0x19, u8::from(v));
    }
    if let Some(v) = cfg.smsoip_enabled {
        b.push_u8(0x1A, u8::from(v));
    }
    if let Some(v) = cfg.vonr_enabled {
        b.push_u8(0x1D, u8::from(v));
    }
    b.finish()
}

/// Decode `QMI_IMSS_SET_IMS_SERVICE_ENABLE_CONFIG` (`0x0049`) response payload.
pub fn decode_imss_set_service_enable_resp(payload: &[u8]) -> Option<ImssSetServiceEnableResp> {
    let (result, error) = parse_qmi_result(payload)?;
    let settings_resp = find_tlv(payload, 0x10)
        .and_then(|v| read_u8(v, 0))
        .map(ImssSettingsResp::from_u8);
    Some(ImssSetServiceEnableResp {
        result,
        error,
        settings_resp,
    })
}

/// Encode `QMI_IMSS_GET_IMS_SERVICE_ENABLE_CONFIG` (`0x004A`) request.
pub fn encode_imss_get_service_enable_config(txn: u16) -> Vec<u8> {
    TlvBuilder::new_request(txn, QMI_IMSS_GET_IMS_SERVICE_ENABLE_CONFIG, 0).finish()
}

/// Decode `QMI_IMSS_GET_IMS_SERVICE_ENABLE_CONFIG` (`0x004A`) response payload.
pub fn decode_imss_get_service_enable_resp(payload: &[u8]) -> Option<ImssGetServiceEnableResp> {
    if !result_ok_or_absent(payload) {
        return None;
    }
    let mut out = ImssGetServiceEnableResp::default();
    for (tag, val) in TlvIter::new(payload) {
        match tag {
            0x10 => out.settings_resp = read_u8(val, 0).map(ImssSettingsResp::from_u8),
            0x11 => out.config.volte_enabled = read_u8(val, 0).map(|b| b != 0),
            0x12 => out.config.vilte_enabled = read_u8(val, 0).map(|b| b != 0),
            0x13 => out.config.mobile_data_enabled = read_u8(val, 0).map(|b| b != 0),
            0x15 => out.config.wifi_calling_enabled = read_u8(val, 0).map(|b| b != 0),
            0x16 => {
                out.config.wifi_calling_preference =
                    read_u32_le(val, 0).map(ImsWfcPreference::from_u32);
            }
            0x17 => out.config.wifi_calling_roam_enabled = read_u8(val, 0).map(|b| b != 0),
            0x19 => out.config.ims_service_enable = read_u8(val, 0).map(|b| b != 0),
            0x1A => out.config.ut_enabled = read_u8(val, 0).map(|b| b != 0),
            0x1B => out.config.smsoip_enabled = read_u8(val, 0).map(|b| b != 0),
            0x1E => out.config.vonr_enabled = read_u8(val, 0).map(|b| b != 0),
            _ => {}
        }
    }
    Some(out)
}

/// Encode `QMI_IMSS_GET_IMS_SIP_CONFIG` (`0x0024`) request.
pub fn encode_imss_get_sip_config(txn: u16) -> Vec<u8> {
    TlvBuilder::new_request(txn, QMI_IMSS_GET_IMS_SIP_CONFIG, 0).finish()
}

/// Decode `QMI_IMSS_GET_IMS_SIP_CONFIG` (`0x0024`) response payload.
pub fn decode_imss_get_sip_config_resp(payload: &[u8]) -> Option<ImsSipConfig> {
    if !result_ok_or_absent(payload) {
        return None;
    }
    let mut cfg = ImsSipConfig::default();
    for (tag, val) in TlvIter::new(payload) {
        match tag {
            0x10 => cfg.settings_resp = read_u8(val, 0).map(ImssSettingsResp::from_u8),
            0x11 => cfg.sip_port = read_u16_le(val, 0),
            0x12 => cfg.timer_sip_reg = read_u32_le(val, 0),
            0x13 => cfg.subscribe_timer = read_u32_le(val, 0),
            0x14 => cfg.timer_t1 = read_u32_le(val, 0),
            0x15 => cfg.timer_t2 = read_u32_le(val, 0),
            0x16 => cfg.timer_tf = read_u32_le(val, 0),
            0x17 => cfg.sigcomp_enabled = read_u8(val, 0).map(|b| b != 0),
            0x18 => cfg.keepalive_enabled = read_u8(val, 0).map(|b| b != 0),
            0x19 => cfg.nat_rport_enabled = read_u8(val, 0).map(|b| b != 0),
            _ => {}
        }
    }
    Some(cfg)
}

/// Encode `QMI_IMSS_GET_IMS_REG_MGR_CONFIG` (`0x0022`) request.
pub fn encode_imss_get_reg_mgr_config(txn: u16) -> Vec<u8> {
    TlvBuilder::new_request(txn, QMI_IMSS_GET_IMS_REG_MGR_CONFIG, 0).finish()
}

/// Decode `QMI_IMSS_GET_IMS_REG_MGR_CONFIG` (`0x0022`) response payload.
pub fn decode_imss_get_reg_mgr_config_resp(payload: &[u8]) -> Option<ImsRegMgrConfig> {
    if !result_ok_or_absent(payload) {
        return None;
    }
    let mut cfg = ImsRegMgrConfig::default();
    for (tag, val) in TlvIter::new(payload) {
        match tag {
            0x10 => cfg.settings_resp = read_u8(val, 0).map(ImssSettingsResp::from_u8),
            0x11 => cfg.pcscf_port = read_u16_le(val, 0),
            0x12 => {
                let s = decode_utf8_trimmed(val);
                if !s.is_empty() {
                    cfg.primary_cscf = Some(s);
                }
            }
            0x13 => cfg.ims_test_mode = read_u8(val, 0).map(|b| b != 0),
            _ => {}
        }
    }
    Some(cfg)
}

// ---------------------------------------------------------------------------
// QMI_IMSA (0x2E) — IMS Application Service Codecs
// ---------------------------------------------------------------------------

/// `QMI_IMSA_IND_REGISTER` (`0x0022`) subscription mask.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImsaIndRegisterConfig {
    /// TLV `0x10`: Subscribe to `REGISTRATION_STATUS_IND` (`0x0023`).
    pub reg_status: bool,
    /// TLV `0x11`: Subscribe to `SERVICE_STATUS_IND` (`0x0024`).
    pub service_status: bool,
    /// TLV `0x12`: Subscribe to RAT handover indications.
    pub rat_handover: bool,
    /// TLV `0x13`: Subscribe to `PDP_STATUS_IND` (`0x0025`).
    pub pdp_status: bool,
    /// TLV `0x14`: Subscribe to ACS status indications.
    pub acs_status: bool,
    /// TLV `0x15`: Subscribe to LTE attach parameter indications.
    pub lte_attach_params: bool,
    /// TLV `0x16`: Subscribe to subscription status indications.
    pub subscription_status: bool,
}

impl Default for ImsaIndRegisterConfig {
    #[inline]
    fn default() -> Self {
        Self {
            reg_status: true,
            service_status: true,
            rat_handover: true,
            pdp_status: true,
            acs_status: false,
            lte_attach_params: false,
            subscription_status: false,
        }
    }
}

/// Decoded IMS registration status from `IMSA_GET_REGISTRATION_STATUS` (`0x0020`)
/// or `IMSA_REGISTRATION_STATUS_IND` (`0x0023`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ImsaRegistrationStatus {
    /// Normalized IMS registration status (`NotRegistered`, `Registering`, `Registered`, `LimitedRegistered`).
    pub status: ImsRegStatus,
    /// Optional SIP/IMS registration failure error code (e.g. `403`, `408`, `503`).
    pub error_code: Option<u16>,
    /// Optional human-readable error message from modem/network.
    pub error_string: Option<String>,
    /// Transport network on which IMS is registered (WWAN, WLAN, IWLAN, NR5G).
    pub network: ImsRatType,
}

/// Decoded IMS service availability from `IMSA_GET_SERVICE_STATUS` (`0x0021`)
/// or `IMSA_SERVICE_STATUS_IND` (`0x0024`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ImsaServiceStatus {
    /// TLV `0x10`: SMSoIP service status.
    pub sms_status: Option<ImsServiceStatus>,
    /// TLV `0x11`: VoIP / VoLTE service status.
    pub voip_status: Option<ImsServiceStatus>,
    /// TLV `0x12`: Video Telephony (ViLTE) service status.
    pub vt_status: Option<ImsServiceStatus>,
    /// TLV `0x13`: SMSoIP transport RAT.
    pub sms_rat: Option<ImsRatType>,
    /// TLV `0x14`: VoIP / VoLTE transport RAT.
    pub voip_rat: Option<ImsRatType>,
    /// TLV `0x15`: ViLTE transport RAT.
    pub vt_rat: Option<ImsRatType>,
    /// TLV `0x16`: UT (Supplementary Services / XCAP) service status.
    pub ut_status: Option<ImsServiceStatus>,
    /// TLV `0x17`: UT transport RAT.
    pub ut_rat: Option<ImsRatType>,
    /// TLV `0x18`: Video Share service status.
    pub vs_status: Option<ImsServiceStatus>,
    /// TLV `0x19`: Call Composer service status.
    pub callcomposer_status: Option<ImsServiceStatus>,
}

/// Decoded `IMSA_PDP_STATUS_IND` (`0x0025`) indication payload.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ImsaPdpStatusInd {
    /// TLV `0x01`: Whether the IMS PDP context is connected.
    pub is_connected: bool,
    /// TLV `0x10`: Optional IMS PDP failure error code (`u32` LE).
    pub failure_error_code: Option<u32>,
    /// TLV `0x11`: Optional `(call_end_reason_type, call_end_reason)` pair.
    pub failure_cause_code: Option<(u16, u16)>,
    /// TLV `0x12`: Optional transport network where PDP failure occurred.
    pub network: Option<ImsRatType>,
    /// TLV `0x13`: Optional APN name (e.g. `"ims"`).
    pub apn_name: Option<String>,
    /// TLV `0x14`: Optional P-CSCF IPv4 address (`4` bytes).
    pub pcscf_ipv4: Option<[u8; 4]>,
    /// TLV `0x15`: Optional P-CSCF IPv6 address (`16` bytes).
    pub pcscf_ipv6: Option<[u8; 16]>,
}

/// Encode `QMI_IMSA_BIND_SUBSCRIPTION` (`0x0033`) request.
///
/// `subscription_type`: `0` = PRIMARY (slot 0), `1` = SECONDARY (slot 1), `2` = TERTIARY.
pub fn encode_imsa_bind_subscription(txn: u16, subscription_type: u32) -> Vec<u8> {
    let mut b = TlvBuilder::new_request(txn, QMI_IMSA_BIND_SUBSCRIPTION, 8);
    b.push_u32(0x10, subscription_type);
    b.finish()
}

/// Encode `QMI_IMSA_IND_REGISTER` (`0x0022`) request.
pub fn encode_imsa_ind_register(txn: u16, cfg: &ImsaIndRegisterConfig) -> Vec<u8> {
    let mut b = TlvBuilder::new_request(txn, QMI_IMSA_IND_REGISTER, 28);
    b.push_u8(0x10, u8::from(cfg.reg_status));
    b.push_u8(0x11, u8::from(cfg.service_status));
    b.push_u8(0x12, u8::from(cfg.rat_handover));
    b.push_u8(0x13, u8::from(cfg.pdp_status));
    if cfg.acs_status {
        b.push_u8(0x14, 1);
    }
    if cfg.lte_attach_params {
        b.push_u8(0x15, 1);
    }
    if cfg.subscription_status {
        b.push_u8(0x16, 1);
    }
    b.finish()
}

/// Encode `QMI_IMSA_GET_REGISTRATION_STATUS` (`0x0020`) request.
pub fn encode_imsa_get_registration_status(txn: u16) -> Vec<u8> {
    TlvBuilder::new_request(txn, QMI_IMSA_GET_REGISTRATION_STATUS, 0).finish()
}

/// Decode `QMI_IMSA_GET_REGISTRATION_STATUS` (`0x0020`) response payload.
pub fn decode_imsa_get_registration_status_resp(payload: &[u8]) -> Option<ImsaRegistrationStatus> {
    if !result_ok_or_absent(payload) {
        return None;
    }
    let mut legacy_reg: Option<bool> = None;
    let mut explicit_status: Option<ImsRegStatus> = None;
    let mut error_code: Option<u16> = None;
    let mut error_string: Option<String> = None;
    let mut network = ImsRatType::Unknown;

    for (tag, val) in TlvIter::new(payload) {
        match tag {
            0x10 => legacy_reg = read_u8(val, 0).map(|b| b != 0),
            0x11 => error_code = read_u16_le(val, 0),
            0x12 => explicit_status = read_u32_le(val, 0).map(ImsRegStatus::from_u32),
            0x13 => {
                let s = decode_utf8_trimmed(val);
                if !s.is_empty() {
                    error_string = Some(s);
                }
            }
            0x14 => {
                if let Some(rat) = read_u32_le(val, 0) {
                    network = ImsRatType::from_u32(rat);
                }
            }
            _ => {}
        }
    }

    let status = match explicit_status {
        Some(s) => s,
        None => match legacy_reg? {
            true => ImsRegStatus::Registered,
            false => ImsRegStatus::NotRegistered,
        },
    };

    Some(ImsaRegistrationStatus {
        status,
        error_code,
        error_string,
        network,
    })
}

/// Decode `QMI_IMSA_REGISTRATION_STATUS_IND` (`0x0023`) indication payload.
///
/// Per `imsa_registration_status_ind_msg_v01`:
/// - `0x01`: mandatory legacy `ims_registered: u8`
/// - `0x10`: optional `ims_registration_failure_error_code: u16 LE`
/// - `0x11`: optional `ims_reg_status: u32 LE` (supersedes `0x01` when present)
/// - `0x12`: optional `registration_error_string`
/// - `0x13`: optional `registration_network: u32 LE`
pub fn decode_imsa_registration_status_ind(payload: &[u8]) -> Option<ImsaRegistrationStatus> {
    let mut legacy_reg: Option<bool> = None;
    let mut explicit_status: Option<ImsRegStatus> = None;
    let mut error_code: Option<u16> = None;
    let mut error_string: Option<String> = None;
    let mut network = ImsRatType::Unknown;

    for (tag, val) in TlvIter::new(payload) {
        match tag {
            0x01 => legacy_reg = read_u8(val, 0).map(|b| b != 0),
            0x10 => error_code = read_u16_le(val, 0),
            0x11 => explicit_status = read_u32_le(val, 0).map(ImsRegStatus::from_u32),
            0x12 => {
                let s = decode_utf8_trimmed(val);
                if !s.is_empty() {
                    error_string = Some(s);
                }
            }
            0x13 => {
                if let Some(rat) = read_u32_le(val, 0) {
                    network = ImsRatType::from_u32(rat);
                }
            }
            _ => {}
        }
    }

    let status = match explicit_status {
        Some(s) => s,
        None => match legacy_reg? {
            true => ImsRegStatus::Registered,
            false => ImsRegStatus::NotRegistered,
        },
    };

    Some(ImsaRegistrationStatus {
        status,
        error_code,
        error_string,
        network,
    })
}

/// Encode `QMI_IMSA_GET_SERVICE_STATUS` (`0x0021`) request.
pub fn encode_imsa_get_service_status(txn: u16) -> Vec<u8> {
    TlvBuilder::new_request(txn, QMI_IMSA_GET_SERVICE_STATUS, 0).finish()
}

/// Decode `QMI_IMSA_GET_SERVICE_STATUS` (`0x0021`) response or
/// `QMI_IMSA_SERVICE_STATUS_IND` (`0x0024`) indication payload.
///
/// Both messages share identical optional TLV tags `0x10..=0x19`.
pub fn decode_imsa_service_status(payload: &[u8]) -> Option<ImsaServiceStatus> {
    if !result_ok_or_absent(payload) {
        return None;
    }
    let mut out = ImsaServiceStatus::default();
    let mut saw_any = false;
    for (tag, val) in TlvIter::new(payload) {
        match tag {
            0x10 => {
                out.sms_status = read_u32_le(val, 0).map(ImsServiceStatus::from_u32);
                saw_any = true;
            }
            0x11 => {
                out.voip_status = read_u32_le(val, 0).map(ImsServiceStatus::from_u32);
                saw_any = true;
            }
            0x12 => {
                out.vt_status = read_u32_le(val, 0).map(ImsServiceStatus::from_u32);
                saw_any = true;
            }
            0x13 => {
                out.sms_rat = read_u32_le(val, 0).map(ImsRatType::from_u32);
                saw_any = true;
            }
            0x14 => {
                out.voip_rat = read_u32_le(val, 0).map(ImsRatType::from_u32);
                saw_any = true;
            }
            0x15 => {
                out.vt_rat = read_u32_le(val, 0).map(ImsRatType::from_u32);
                saw_any = true;
            }
            0x16 => {
                out.ut_status = read_u32_le(val, 0).map(ImsServiceStatus::from_u32);
                saw_any = true;
            }
            0x17 => {
                out.ut_rat = read_u32_le(val, 0).map(ImsRatType::from_u32);
                saw_any = true;
            }
            0x18 => {
                out.vs_status = read_u32_le(val, 0).map(ImsServiceStatus::from_u32);
                saw_any = true;
            }
            0x19 => {
                out.callcomposer_status = read_u32_le(val, 0).map(ImsServiceStatus::from_u32);
                saw_any = true;
            }
            _ => {}
        }
    }
    if saw_any || parse_qmi_result(payload).is_some() {
        Some(out)
    } else {
        None
    }
}

/// Decode `QMI_IMSA_PDP_STATUS_IND` (`0x0025`) indication payload.
pub fn decode_imsa_pdp_status_ind(payload: &[u8]) -> Option<ImsaPdpStatusInd> {
    let is_connected = find_tlv(payload, 0x01).and_then(|v| read_u8(v, 0))? != 0;
    let mut ind = ImsaPdpStatusInd {
        is_connected,
        ..ImsaPdpStatusInd::default()
    };

    for (tag, val) in TlvIter::new(payload) {
        match tag {
            0x10 => ind.failure_error_code = read_u32_le(val, 0),
            0x11 => {
                if let (Some(t), Some(r)) = (read_u16_le(val, 0), read_u16_le(val, 2)) {
                    ind.failure_cause_code = Some((t, r));
                }
            }
            0x12 => ind.network = read_u32_le(val, 0).map(ImsRatType::from_u32),
            0x13 => {
                let s = decode_utf8_trimmed(val);
                if !s.is_empty() {
                    ind.apn_name = Some(s);
                }
            }
            0x14 => {
                if val.len() == 4 {
                    ind.pcscf_ipv4 = Some([val[0], val[1], val[2], val[3]]);
                }
            }
            0x15 => {
                if val.len() == 16 {
                    let mut addr = [0u8; 16];
                    addr.copy_from_slice(val);
                    ind.pcscf_ipv6 = Some(addr);
                }
            }
            _ => {}
        }
    }
    Some(ind)
}

// ---------------------------------------------------------------------------
// QMI_IMS_DCM (0x49) — IMS Data Connection Manager Codecs
// ---------------------------------------------------------------------------

/// Request parameters for `QMI_IMS_DCM_PDP_ACTIVATE` (`0x0020`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImsDcmPdpActivateReq {
    /// TLV `0x01`: APN name (default `"ims"`).
    pub apn_name: String,
    /// TLV `0x02`: APN type (default `ImsDcmApnType::Ims`).
    pub apn_type: ImsDcmApnType,
    /// TLV `0x03`: RAT type (default `ImsDcmRatType::Lte`).
    pub rat_type: ImsDcmRatType,
    /// TLV `0x04`: IP family (default `ImsIpFamily::Ipv4v6`).
    pub family_type: ImsIpFamily,
    /// Optional TLV `0x10`: 3GPP profile index.
    pub profile_num: Option<u8>,
    /// Optional TLV `0x11`: Emergency IMS PDN flag.
    pub is_emergency: Option<bool>,
}

impl Default for ImsDcmPdpActivateReq {
    fn default() -> Self {
        Self::default_ims()
    }
}

impl ImsDcmPdpActivateReq {
    /// Standard IMS PDN activation request (`apn = "ims"`, LTE, IPv4v6).
    pub fn default_ims() -> Self {
        Self {
            apn_name: IMS_DEFAULT_APN.to_string(),
            apn_type: ImsDcmApnType::Ims,
            rat_type: ImsDcmRatType::Lte,
            family_type: ImsIpFamily::Ipv4v6,
            profile_num: None,
            is_emergency: Some(false),
        }
    }
}

/// Decoded response for `QMI_IMS_DCM_PDP_ACTIVATE` (`0x0020`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImsDcmPdpActivateResp {
    pub result: u16,
    pub error: u16,
    /// TLV `0x10`: Assigned IMS PDP context handle.
    pub pdp_id: Option<u8>,
    /// TLV `0x11`: Optional DCM-specific PDP error code.
    pub pdp_error: Option<u32>,
}

/// Decoded response for `QMI_IMS_DCM_PDP_DEACTIVATE` (`0x0021`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImsDcmPdpDeactivateResp {
    pub result: u16,
    pub error: u16,
    /// TLV `0x10`: Deactivated PDP context handle.
    pub pdp_id: Option<u8>,
}

/// Decoded response for `QMI_IMS_DCM_PDP_GET_IP_ADDR` (`0x0022`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ImsDcmIpAddrInfo {
    /// TLV `0x10`: PDP context handle.
    pub pdp_id: Option<u8>,
    /// TLV `0x11`: Negotiated IP family.
    pub family_type: Option<ImsIpFamily>,
    /// TLV `0x12`: UE IPv4 address (binary 4 bytes or dotted-quad ASCII).
    pub ipv4_addr: Option<[u8; 4]>,
    /// TLV `0x13`: UE IPv6 address (binary 16 bytes or hex ASCII).
    pub ipv6_addr: Option<[u8; 16]>,
    /// TLV `0x14`: One or more P-CSCF IPv4 addresses (4 bytes each, or ASCII).
    pub pcscf_ipv4: Vec<[u8; 4]>,
    /// TLV `0x15`: One or more P-CSCF IPv6 addresses (16 bytes each, or ASCII).
    pub pcscf_ipv6: Vec<[u8; 16]>,
    /// TLV `0x16`: Optional primary DNS IPv4 address.
    pub dns_ipv4: Option<[u8; 4]>,
    /// TLV `0x17`: Optional primary DNS IPv6 address.
    pub dns_ipv6: Option<[u8; 16]>,
    /// TLV `0x18`: Optional link MTU in bytes.
    pub mtu: Option<u16>,
}

/// Encode `QMI_IMS_DCM_PDP_ACTIVATE` (`0x0020`) request.
pub fn encode_ims_dcm_pdp_activate(txn: u16, req: &ImsDcmPdpActivateReq) -> Vec<u8> {
    let apn = if req.apn_name.is_empty() {
        IMS_DEFAULT_APN
    } else {
        req.apn_name.as_str()
    };
    let mut b = TlvBuilder::new_request(txn, QMI_IMS_DCM_PDP_ACTIVATE, 32 + apn.len());
    b.push_str(0x01, apn);
    b.push_u32(0x02, req.apn_type.to_u32());
    b.push_u32(0x03, req.rat_type.to_u32());
    b.push_u32(0x04, req.family_type.to_u32());
    if let Some(profile) = req.profile_num {
        b.push_u8(0x10, profile);
    }
    if let Some(emerg) = req.is_emergency {
        b.push_u8(0x11, u8::from(emerg));
    }
    b.finish()
}

/// Decode `QMI_IMS_DCM_PDP_ACTIVATE` (`0x0020`) response payload.
pub fn decode_ims_dcm_pdp_activate_resp(payload: &[u8]) -> Option<ImsDcmPdpActivateResp> {
    let (result, error) = parse_qmi_result(payload)?;
    let pdp_id = find_tlv(payload, 0x10).and_then(|v| read_u8(v, 0));
    let pdp_error = find_tlv(payload, 0x11).and_then(|v| read_u32_le(v, 0));
    Some(ImsDcmPdpActivateResp {
        result,
        error,
        pdp_id,
        pdp_error,
    })
}

/// Encode `QMI_IMS_DCM_PDP_DEACTIVATE` (`0x0021`) request.
pub fn encode_ims_dcm_pdp_deactivate(txn: u16, pdp_id: u8) -> Vec<u8> {
    let mut b = TlvBuilder::new_request(txn, QMI_IMS_DCM_PDP_DEACTIVATE, 4);
    b.push_u8(0x01, pdp_id);
    b.finish()
}

/// Decode `QMI_IMS_DCM_PDP_DEACTIVATE` (`0x0021`) response payload.
pub fn decode_ims_dcm_pdp_deactivate_resp(payload: &[u8]) -> Option<ImsDcmPdpDeactivateResp> {
    let (result, error) = parse_qmi_result(payload)?;
    let pdp_id = find_tlv(payload, 0x10).and_then(|v| read_u8(v, 0));
    Some(ImsDcmPdpDeactivateResp {
        result,
        error,
        pdp_id,
    })
}

/// Encode `QMI_IMS_DCM_PDP_GET_IP_ADDR` (`0x0022`) request.
pub fn encode_ims_dcm_pdp_get_ip_addr(txn: u16, pdp_id: u8, family: ImsIpFamily) -> Vec<u8> {
    let mut b = TlvBuilder::new_request(txn, QMI_IMS_DCM_PDP_GET_IP_ADDR, 12);
    b.push_u8(0x01, pdp_id);
    b.push_u32(0x02, family.to_u32());
    b.finish()
}

fn parse_ipv4_tlv_single(val: &[u8]) -> Option<[u8; 4]> {
    if val.len() == 4 {
        Some([val[0], val[1], val[2], val[3]])
    } else {
        parse_ipv4_str(&decode_utf8_trimmed(val))
    }
}

fn parse_ipv6_tlv_single(val: &[u8]) -> Option<[u8; 16]> {
    if val.len() == 16 {
        let mut out = [0u8; 16];
        out.copy_from_slice(val);
        Some(out)
    } else {
        parse_ipv6_str(&decode_utf8_trimmed(val))
    }
}

fn parse_ipv4_tlv_list(val: &[u8], out: &mut Vec<[u8; 4]>) {
    if !val.is_empty() && val.len() % 4 == 0 && val.iter().any(|&b| !b.is_ascii_graphic()) {
        for chunk in val.chunks_exact(4) {
            let addr = [chunk[0], chunk[1], chunk[2], chunk[3]];
            if !out.contains(&addr) {
                out.push(addr);
            }
        }
        return;
    }
    if val.len() == 4 {
        let addr = [val[0], val[1], val[2], val[3]];
        if !out.contains(&addr) {
            out.push(addr);
        }
        return;
    }
    let s = decode_utf8_trimmed(val);
    if let Some(addr) = parse_ipv4_str(&s) {
        if !out.contains(&addr) {
            out.push(addr);
        }
    } else if val.len() % 4 == 0 {
        for chunk in val.chunks_exact(4) {
            let addr = [chunk[0], chunk[1], chunk[2], chunk[3]];
            if !out.contains(&addr) {
                out.push(addr);
            }
        }
    }
}

fn parse_ipv6_tlv_list(val: &[u8], out: &mut Vec<[u8; 16]>) {
    if !val.is_empty() && val.len() % 16 == 0 && val.iter().any(|&b| !b.is_ascii_graphic()) {
        for chunk in val.chunks_exact(16) {
            let mut addr = [0u8; 16];
            addr.copy_from_slice(chunk);
            if !out.contains(&addr) {
                out.push(addr);
            }
        }
        return;
    }
    let s = decode_utf8_trimmed(val);
    if let Some(addr) = parse_ipv6_str(&s) {
        if !out.contains(&addr) {
            out.push(addr);
        }
    } else if val.len() % 16 == 0 {
        for chunk in val.chunks_exact(16) {
            let mut addr = [0u8; 16];
            addr.copy_from_slice(chunk);
            if !out.contains(&addr) {
                out.push(addr);
            }
        }
    }
}

/// Decode `QMI_IMS_DCM_PDP_GET_IP_ADDR` (`0x0022`) response payload.
pub fn decode_ims_dcm_pdp_get_ip_addr_resp(payload: &[u8]) -> Option<ImsDcmIpAddrInfo> {
    if !result_ok_or_absent(payload) {
        return None;
    }
    let mut info = ImsDcmIpAddrInfo::default();
    for (tag, val) in TlvIter::new(payload) {
        match tag {
            0x10 => info.pdp_id = read_u8(val, 0),
            0x11 => info.family_type = read_u32_le(val, 0).map(ImsIpFamily::from_u32),
            0x12 => info.ipv4_addr = parse_ipv4_tlv_single(val),
            0x13 => info.ipv6_addr = parse_ipv6_tlv_single(val),
            0x14 => parse_ipv4_tlv_list(val, &mut info.pcscf_ipv4),
            0x15 => parse_ipv6_tlv_list(val, &mut info.pcscf_ipv6),
            0x16 => info.dns_ipv4 = parse_ipv4_tlv_single(val),
            0x17 => info.dns_ipv6 = parse_ipv6_tlv_single(val),
            0x18 => info.mtu = read_u16_le(val, 0),
            _ => {}
        }
    }
    Some(info)
}

// ---------------------------------------------------------------------------
// DSDS Per-Slot IMS State Engine
// ---------------------------------------------------------------------------

/// Lifecycle state of the dedicated `"ims"` PDN on a SIM slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ImsPdpState {
    #[default]
    Disconnected,
    Activating,
    Connected,
    Deactivating,
    Failed,
}

/// High-level event emitted when a QMI IMS frame updates `ImsModemState`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImsEvent {
    ServiceEnableConfigUpdated(ImsServiceEnableConfig),
    ServiceEnableAck(ImssSetServiceEnableResp),
    SipConfigUpdated(ImsSipConfig),
    RegMgrConfigUpdated(ImsRegMgrConfig),
    RegistrationChanged(ImsaRegistrationStatus),
    ServiceStatusChanged(ImsaServiceStatus),
    PdpStatusChanged(ImsaPdpStatusInd),
    DcmPdpActivated(ImsDcmPdpActivateResp),
    DcmPdpDeactivated(ImsDcmPdpDeactivateResp),
    DcmIpAddressUpdated(ImsDcmIpAddrInfo),
}

/// Per-SIM-slot IMS state machine tracking VoLTE, ViLTE, SMSoIP, UT, P-CSCF
/// IPv4/IPv6 addresses, and IMS PDN lifecycle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImsModemState {
    pub slot_id: u8,
    pub reg_status: ImsRegStatus,
    pub reg_network: ImsRatType,
    pub reg_error_code: Option<u16>,
    pub reg_error_string: Option<String>,

    // Per-capability IMS service statuses & RATs
    pub volte_status: ImsServiceStatus,
    pub volte_rat: ImsRatType,
    pub vilte_status: ImsServiceStatus,
    pub vilte_rat: ImsRatType,
    pub smsoip_status: ImsServiceStatus,
    pub smsoip_rat: ImsRatType,
    pub ut_status: ImsServiceStatus,
    pub ut_rat: ImsRatType,

    // QMI_IMSS cached configs
    pub service_config: ImsServiceEnableConfig,
    pub sip_config: Option<ImsSipConfig>,
    pub reg_mgr_config: Option<ImsRegMgrConfig>,

    // P-CSCF endpoints (IPv4 & IPv6)
    pub pcscf_ipv4: Vec<[u8; 4]>,
    pub pcscf_ipv6: Vec<[u8; 16]>,
    pub primary_cscf: Option<String>,

    // IMS PDN state (QMI_IMS_DCM / IMSA_PDP_STATUS_IND)
    pub pdp_state: ImsPdpState,
    pub pdp_id: Option<u8>,
    pub pdp_apn: String,
    pub pdp_ip_family: ImsIpFamily,
    pub ue_ipv4: Option<[u8; 4]>,
    pub ue_ipv6: Option<[u8; 16]>,
    pub pdp_failure_code: Option<u32>,
    pub pdp_mtu: Option<u16>,
}

impl Default for ImsModemState {
    fn default() -> Self {
        Self::new(0)
    }
}

impl ImsModemState {
    /// Create a fresh disconnected IMS state for `slot_id`.
    pub fn new(slot_id: u8) -> Self {
        Self {
            slot_id,
            reg_status: ImsRegStatus::NotRegistered,
            reg_network: ImsRatType::Unknown,
            reg_error_code: None,
            reg_error_string: None,
            volte_status: ImsServiceStatus::NoService,
            volte_rat: ImsRatType::Unknown,
            vilte_status: ImsServiceStatus::NoService,
            vilte_rat: ImsRatType::Unknown,
            smsoip_status: ImsServiceStatus::NoService,
            smsoip_rat: ImsRatType::Unknown,
            ut_status: ImsServiceStatus::NoService,
            ut_rat: ImsRatType::Unknown,
            service_config: ImsServiceEnableConfig::default(),
            sip_config: None,
            reg_mgr_config: None,
            pcscf_ipv4: Vec::new(),
            pcscf_ipv6: Vec::new(),
            primary_cscf: None,
            pdp_state: ImsPdpState::Disconnected,
            pdp_id: None,
            pdp_apn: IMS_DEFAULT_APN.to_string(),
            pdp_ip_family: ImsIpFamily::Ipv4v6,
            ue_ipv4: None,
            ue_ipv6: None,
            pdp_failure_code: None,
            pdp_mtu: None,
        }
    }

    /// Reset all dynamic registration, service, P-CSCF, and PDN state on this slot.
    pub fn reset(&mut self) {
        let slot = self.slot_id;
        *self = Self::new(slot);
    }

    #[inline]
    pub fn is_ims_registered(&self) -> bool {
        self.reg_status.is_registered()
    }

    #[inline]
    pub fn is_volte_ready(&self) -> bool {
        self.is_ims_registered() && self.volte_status.is_available()
    }

    #[inline]
    pub fn is_vilte_ready(&self) -> bool {
        self.is_ims_registered() && self.vilte_status.is_available()
    }

    #[inline]
    pub fn is_smsoip_ready(&self) -> bool {
        self.is_ims_registered() && self.smsoip_status.is_available()
    }

    #[inline]
    pub fn is_ut_ready(&self) -> bool {
        self.is_ims_registered() && self.ut_status.is_available()
    }

    #[inline]
    pub fn is_pdp_connected(&self) -> bool {
        self.pdp_state == ImsPdpState::Connected
    }

    /// Record a unique P-CSCF IPv4 address.
    pub fn add_pcscf_ipv4(&mut self, addr: [u8; 4]) {
        if addr != [0, 0, 0, 0] && !self.pcscf_ipv4.contains(&addr) {
            self.pcscf_ipv4.push(addr);
        }
    }

    /// Record a unique P-CSCF IPv6 address.
    pub fn add_pcscf_ipv6(&mut self, addr: [u8; 16]) {
        if addr != [0u8; 16] && !self.pcscf_ipv6.contains(&addr) {
            self.pcscf_ipv6.push(addr);
        }
    }

    /// Apply a `QMI_IMSA` registration status response or indication.
    pub fn apply_registration_status(&mut self, reg: &ImsaRegistrationStatus) {
        self.reg_status = reg.status;
        if reg.network != ImsRatType::Unknown {
            self.reg_network = reg.network;
        }
        self.reg_error_code = reg.error_code;
        self.reg_error_string = reg.error_string.clone();
        if reg.status == ImsRegStatus::NotRegistered {
            self.volte_status = ImsServiceStatus::NoService;
            self.vilte_status = ImsServiceStatus::NoService;
            self.smsoip_status = ImsServiceStatus::NoService;
            self.ut_status = ImsServiceStatus::NoService;
        }
    }

    /// Apply a `QMI_IMSA` service status response or indication.
    pub fn apply_service_status(&mut self, svc: &ImsaServiceStatus) {
        if let Some(s) = svc.voip_status {
            self.volte_status = s;
        }
        if let Some(r) = svc.voip_rat {
            self.volte_rat = r;
        }
        if let Some(s) = svc.vt_status {
            self.vilte_status = s;
        }
        if let Some(r) = svc.vt_rat {
            self.vilte_rat = r;
        }
        if let Some(s) = svc.sms_status {
            self.smsoip_status = s;
        }
        if let Some(r) = svc.sms_rat {
            self.smsoip_rat = r;
        }
        if let Some(s) = svc.ut_status {
            self.ut_status = s;
        }
        if let Some(r) = svc.ut_rat {
            self.ut_rat = r;
        }
    }

    /// Apply an `IMSA_PDP_STATUS_IND` (`0x0025`) update.
    pub fn apply_pdp_status_ind(&mut self, ind: &ImsaPdpStatusInd) {
        if let Some(ref apn) = ind.apn_name {
            self.pdp_apn = apn.clone();
        }
        if ind.is_connected {
            self.pdp_state = ImsPdpState::Connected;
            self.pdp_failure_code = None;
            if let Some(v4) = ind.pcscf_ipv4 {
                self.add_pcscf_ipv4(v4);
            }
            if let Some(v6) = ind.pcscf_ipv6 {
                self.add_pcscf_ipv6(v6);
            }
        } else {
            self.pdp_state = if ind.failure_error_code.is_some() || ind.failure_cause_code.is_some()
            {
                ImsPdpState::Failed
            } else {
                ImsPdpState::Disconnected
            };
            self.pdp_failure_code = ind.failure_error_code;
            self.ue_ipv4 = None;
            self.ue_ipv6 = None;
            self.pcscf_ipv4.clear();
            self.pcscf_ipv6.clear();
        }
    }

    /// Apply a `QMI_IMSS` service enable configuration update.
    pub fn apply_service_enable_config(&mut self, cfg: &ImsServiceEnableConfig) {
        self.service_config.merge_from(cfg);
    }

    /// Apply a `QMI_IMSS` SIP configuration response.
    pub fn apply_sip_config(&mut self, cfg: ImsSipConfig) {
        self.sip_config = Some(cfg);
    }

    /// Apply a `QMI_IMSS` Registration Manager config response.
    ///
    /// If `primary_cscf` parses as an IPv4 or IPv6 literal, it is also recorded
    /// in `pcscf_ipv4` or `pcscf_ipv6`.
    pub fn apply_reg_mgr_config(&mut self, cfg: ImsRegMgrConfig) {
        if let Some(ref cscf) = cfg.primary_cscf {
            self.primary_cscf = Some(cscf.clone());
            if let Some(v4) = parse_ipv4_str(cscf) {
                self.add_pcscf_ipv4(v4);
            } else if let Some(v6) = parse_ipv6_str(cscf) {
                self.add_pcscf_ipv6(v6);
            }
        }
        self.reg_mgr_config = Some(cfg);
    }

    /// Apply a `QMI_IMS_DCM_PDP_ACTIVATE` response.
    pub fn apply_dcm_pdp_activate(&mut self, resp: &ImsDcmPdpActivateResp) {
        if resp.result == QMI_RESULT_SUCCESS && resp.pdp_error.unwrap_or(0) == 0 {
            self.pdp_id = resp.pdp_id;
            self.pdp_state = ImsPdpState::Connected;
            self.pdp_failure_code = None;
        } else {
            self.pdp_state = ImsPdpState::Failed;
            self.pdp_failure_code = resp.pdp_error.or(Some(resp.error as u32));
        }
    }

    /// Apply a `QMI_IMS_DCM_PDP_DEACTIVATE` response.
    pub fn apply_dcm_pdp_deactivate(&mut self, resp: &ImsDcmPdpDeactivateResp) {
        if resp.result == QMI_RESULT_SUCCESS {
            self.pdp_state = ImsPdpState::Disconnected;
            self.pdp_id = None;
            self.ue_ipv4 = None;
            self.ue_ipv6 = None;
            self.pcscf_ipv4.clear();
            self.pcscf_ipv6.clear();
            self.pdp_mtu = None;
        }
    }

    /// Apply a `QMI_IMS_DCM_PDP_GET_IP_ADDR` response.
    pub fn apply_dcm_ip_info(&mut self, info: &ImsDcmIpAddrInfo) {
        if let Some(id) = info.pdp_id {
            self.pdp_id = Some(id);
        }
        if let Some(fam) = info.family_type {
            self.pdp_ip_family = fam;
        }
        if info.ipv4_addr.is_some() {
            self.ue_ipv4 = info.ipv4_addr;
        }
        if info.ipv6_addr.is_some() {
            self.ue_ipv6 = info.ipv6_addr;
        }
        for &addr in &info.pcscf_ipv4 {
            self.add_pcscf_ipv4(addr);
        }
        for &addr in &info.pcscf_ipv6 {
            self.add_pcscf_ipv6(addr);
        }
        if info.mtu.is_some() {
            self.pdp_mtu = info.mtu;
        }
        if self.ue_ipv4.is_some() || self.ue_ipv6.is_some() {
            self.pdp_state = ImsPdpState::Connected;
        }
    }

    /// Decode and apply a raw QMI response or indication frame for `QMI_IMSS`,
    /// `QMI_IMSA`, or `QMI_IMS_DCM`.
    pub fn dispatch_frame(&mut self, service_id: u16, frame: &[u8]) -> Option<ImsEvent> {
        let (hdr, payload) = decode_ims_frame(frame)?;
        if hdr.ctrl_flags != QMI_CTRL_RESP && hdr.ctrl_flags != QMI_CTRL_IND {
            return None;
        }

        match (service_id, hdr.ctrl_flags, hdr.msg_id) {
            (QMI_SVC_IMSS, QMI_CTRL_RESP, QMI_IMSS_SET_IMS_SERVICE_ENABLE_CONFIG) => {
                let resp = decode_imss_set_service_enable_resp(payload)?;
                Some(ImsEvent::ServiceEnableAck(resp))
            }
            (QMI_SVC_IMSS, QMI_CTRL_RESP, QMI_IMSS_GET_IMS_SERVICE_ENABLE_CONFIG) => {
                let resp = decode_imss_get_service_enable_resp(payload)?;
                self.apply_service_enable_config(&resp.config);
                Some(ImsEvent::ServiceEnableConfigUpdated(resp.config))
            }
            (QMI_SVC_IMSS, QMI_CTRL_IND, QMI_IMSS_IMS_SERVICE_ENABLE_CONFIG_IND) => {
                let resp = decode_imss_get_service_enable_resp(payload)?;
                self.apply_service_enable_config(&resp.config);
                Some(ImsEvent::ServiceEnableConfigUpdated(resp.config))
            }
            (QMI_SVC_IMSS, QMI_CTRL_RESP, QMI_IMSS_GET_IMS_SIP_CONFIG) => {
                let cfg = decode_imss_get_sip_config_resp(payload)?;
                self.apply_sip_config(cfg);
                Some(ImsEvent::SipConfigUpdated(cfg))
            }
            (QMI_SVC_IMSS, QMI_CTRL_RESP, QMI_IMSS_GET_IMS_REG_MGR_CONFIG) => {
                let cfg = decode_imss_get_reg_mgr_config_resp(payload)?;
                self.apply_reg_mgr_config(cfg.clone());
                Some(ImsEvent::RegMgrConfigUpdated(cfg))
            }
            (QMI_SVC_IMSA, QMI_CTRL_RESP, QMI_IMSA_GET_REGISTRATION_STATUS) => {
                let reg = decode_imsa_get_registration_status_resp(payload)?;
                self.apply_registration_status(&reg);
                Some(ImsEvent::RegistrationChanged(reg))
            }
            (QMI_SVC_IMSA, QMI_CTRL_IND, QMI_IMSA_REGISTRATION_STATUS_IND) => {
                let reg = decode_imsa_registration_status_ind(payload)?;
                self.apply_registration_status(&reg);
                Some(ImsEvent::RegistrationChanged(reg))
            }
            (QMI_SVC_IMSA, QMI_CTRL_RESP, QMI_IMSA_GET_SERVICE_STATUS)
            | (QMI_SVC_IMSA, QMI_CTRL_IND, QMI_IMSA_SERVICE_STATUS_IND) => {
                let svc = decode_imsa_service_status(payload)?;
                self.apply_service_status(&svc);
                Some(ImsEvent::ServiceStatusChanged(svc))
            }
            (QMI_SVC_IMSA, QMI_CTRL_IND, QMI_IMSA_PDP_STATUS_IND) => {
                let ind = decode_imsa_pdp_status_ind(payload)?;
                self.apply_pdp_status_ind(&ind);
                Some(ImsEvent::PdpStatusChanged(ind))
            }
            (QMI_SVC_IMS_DCM, QMI_CTRL_RESP, QMI_IMS_DCM_PDP_ACTIVATE) => {
                let resp = decode_ims_dcm_pdp_activate_resp(payload)?;
                self.apply_dcm_pdp_activate(&resp);
                Some(ImsEvent::DcmPdpActivated(resp))
            }
            (QMI_SVC_IMS_DCM, QMI_CTRL_RESP, QMI_IMS_DCM_PDP_DEACTIVATE) => {
                let resp = decode_ims_dcm_pdp_deactivate_resp(payload)?;
                self.apply_dcm_pdp_deactivate(&resp);
                Some(ImsEvent::DcmPdpDeactivated(resp))
            }
            (QMI_SVC_IMS_DCM, QMI_CTRL_RESP, QMI_IMS_DCM_PDP_GET_IP_ADDR) => {
                let info = decode_ims_dcm_pdp_get_ip_addr_resp(payload)?;
                self.apply_dcm_ip_info(&info);
                Some(ImsEvent::DcmIpAddressUpdated(info))
            }
            _ => None,
        }
    }
}

/// DSDS dual-SIM IMS state manager holding independent `ImsModemState`
/// instances for Slot 0 and Slot 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DsdsImsState {
    slots: [ImsModemState; MAX_IMS_SLOTS],
}

impl Default for DsdsImsState {
    fn default() -> Self {
        Self::new()
    }
}

impl DsdsImsState {
    /// Initialize clean IMS state for both DSDS slots (`0` and `1`).
    pub fn new() -> Self {
        Self {
            slots: [ImsModemState::new(0), ImsModemState::new(1)],
        }
    }

    /// Borrow immutable state for `slot_id` (`0` or `1`).
    #[inline]
    pub fn slot(&self, slot_id: usize) -> Option<&ImsModemState> {
        self.slots.get(slot_id)
    }

    /// Borrow mutable state for `slot_id` (`0` or `1`).
    #[inline]
    pub fn slot_mut(&mut self, slot_id: usize) -> Option<&mut ImsModemState> {
        self.slots.get_mut(slot_id)
    }

    /// Dispatch a raw QMI IMS frame directly into `slot_id`.
    #[inline]
    pub fn dispatch_frame(
        &mut self,
        slot_id: usize,
        service_id: u16,
        frame: &[u8],
    ) -> Option<ImsEvent> {
        self.slots
            .get_mut(slot_id)?
            .dispatch_frame(service_id, frame)
    }

    /// Reset a single SIM slot's IMS state without affecting the peer slot.
    #[inline]
    pub fn reset_slot(&mut self, slot_id: usize) {
        if let Some(s) = self.slots.get_mut(slot_id) {
            s.reset();
        }
    }

    /// Count how many DSDS slots currently have VoLTE ready.
    pub fn active_volte_count(&self) -> usize {
        self.slots.iter().filter(|s| s.is_volte_ready()).count()
    }
}

// ---------------------------------------------------------------------------
// Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::qmi_codecs::{QMI_CTRL_REQ, QMI_TLV_RESULT};

    fn push_qmi_result(b: &mut TlvBuilder, result: u16, error: u16) {
        let mut raw = [0u8; 4];
        raw[0..2].copy_from_slice(&result.to_le_bytes());
        raw[2..4].copy_from_slice(&error.to_le_bytes());
        b.push_raw(QMI_TLV_RESULT, &raw);
    }

    #[test]
    fn test_ghidra_verified_sm8735_ims_ids_and_bind_encoders() {
        assert_eq!(QMI_SVC_IMSS, 0x0012);
        assert_eq!(QMI_SVC_IMSP, 0x001F);
        assert_eq!(QMI_SVC_IMSA, 0x0021);
        assert_eq!(QMI_SVC_IMS_DCM, 0x0302);

        assert_eq!(QMI_IMSS_SET_IMS_SIP_CONFIG, 0x0020);
        assert_eq!(QMI_IMSS_SET_IMS_REG_MGR_CONFIG, 0x0021);
        assert_eq!(QMI_IMSS_GET_IMS_SIP_CONFIG, 0x0025);
        assert_eq!(QMI_IMSS_GET_IMS_REG_MGR_CONFIG, 0x0026);
        assert_eq!(QMI_IMSS_SET_IMS_SERVICE_ENABLE_CONFIG, 0x008F);
        assert_eq!(QMI_IMSS_GET_IMS_SERVICE_ENABLE_CONFIG, 0x0090);
        assert_eq!(QMI_IMSS_BIND_SUBSCRIPTION, 0x0098);

        assert_eq!(QMI_IMSA_PDP_STATUS_IND, 0x0026);
        assert_eq!(QMI_IMSA_BIND_SUBSCRIPTION, 0x0033);

        let imss_bind = encode_imss_bind_subscription(0x0001, 0);
        let (h1, p1) = decode_ims_frame(&imss_bind).unwrap();
        assert_eq!(h1.msg_id, 0x0098);
        assert_eq!(find_tlv(p1, 0x01), Some(&0u32.to_le_bytes()[..]));

        let imsa_bind = encode_imsa_bind_subscription(0x0002, 1);
        let (h2, p2) = decode_ims_frame(&imsa_bind).unwrap();
        assert_eq!(h2.msg_id, 0x0033);
        assert_eq!(find_tlv(p2, 0x10), Some(&1u32.to_le_bytes()[..]));
    }

    #[test]
    fn test_imss_set_and_get_service_enable_config_roundtrip() {
        let cfg = ImsServiceEnableConfig::full_volte_vilte();
        let frame = encode_imss_set_service_enable_config(0x0011, &cfg);
        let (hdr, payload) = decode_ims_frame(&frame).expect("valid QMI frame");
        assert_eq!(hdr.ctrl_flags, QMI_CTRL_REQ);
        assert_eq!(hdr.txn_id, 0x0011);
        assert_eq!(hdr.msg_id, QMI_IMSS_SET_IMS_SERVICE_ENABLE_CONFIG);
        assert_eq!(find_tlv(payload, 0x10), Some(&[1u8][..]));
        assert_eq!(find_tlv(payload, 0x11), Some(&[1u8][..]));
        assert_eq!(find_tlv(payload, 0x12), Some(&[1u8][..]));
        assert_eq!(find_tlv(payload, 0x14), Some(&[0u8][..]));
        assert_eq!(find_tlv(payload, 0x18), Some(&[1u8][..]));
        assert_eq!(find_tlv(payload, 0x19), Some(&[1u8][..]));
        assert_eq!(find_tlv(payload, 0x1A), Some(&[1u8][..]));
        assert_eq!(find_tlv(payload, 0x1D), Some(&[1u8][..]));

        // SET response
        let mut set_resp = TlvBuilder::with_capacity(
            QMI_CTRL_RESP,
            0x0011,
            QMI_IMSS_SET_IMS_SERVICE_ENABLE_CONFIG,
            16,
        );
        push_qmi_result(&mut set_resp, QMI_RESULT_SUCCESS, 0);
        set_resp.push_u8(0x10, ImssSettingsResp::NoErr.to_u8());
        let set_resp_frame = set_resp.finish();
        let (_, set_payload) = decode_ims_frame(&set_resp_frame).unwrap();
        let decoded_set = decode_imss_set_service_enable_resp(set_payload).unwrap();
        assert_eq!(decoded_set.result, QMI_RESULT_SUCCESS);
        assert_eq!(decoded_set.settings_resp, Some(ImssSettingsResp::NoErr));

        // GET request
        let get_req = encode_imss_get_service_enable_config(0x0012);
        let (get_hdr, get_payload) = decode_ims_frame(&get_req).unwrap();
        assert_eq!(get_hdr.msg_id, QMI_IMSS_GET_IMS_SERVICE_ENABLE_CONFIG);
        assert!(get_payload.is_empty());

        // GET response
        let mut get_resp = TlvBuilder::with_capacity(
            QMI_CTRL_RESP,
            0x0012,
            QMI_IMSS_GET_IMS_SERVICE_ENABLE_CONFIG,
            48,
        );
        push_qmi_result(&mut get_resp, QMI_RESULT_SUCCESS, 0);
        get_resp
            .push_u8(0x10, ImssSettingsResp::NoErr.to_u8())
            .push_u8(0x11, 1)
            .push_u8(0x12, 1)
            .push_u8(0x13, 1)
            .push_u8(0x15, 1)
            .push_u32(0x16, ImsWfcPreference::WifiPreferred.to_u32())
            .push_u8(0x17, 0)
            .push_u8(0x19, 1)
            .push_u8(0x1A, 1)
            .push_u8(0x1B, 1)
            .push_u8(0x1E, 1);
        let get_resp_frame = get_resp.finish();
        let (_, resp_payload) = decode_ims_frame(&get_resp_frame).unwrap();
        let decoded_get = decode_imss_get_service_enable_resp(resp_payload).unwrap();
        assert_eq!(decoded_get.settings_resp, Some(ImssSettingsResp::NoErr));
        assert_eq!(decoded_get.config.ims_service_enable, Some(true));
        assert_eq!(decoded_get.config.volte_enabled, Some(true));
        assert_eq!(decoded_get.config.vilte_enabled, Some(true));
        assert_eq!(
            decoded_get.config.wifi_calling_preference,
            Some(ImsWfcPreference::WifiPreferred)
        );
        assert_eq!(decoded_get.config.ut_enabled, Some(true));
        assert_eq!(decoded_get.config.smsoip_enabled, Some(true));
        assert_eq!(decoded_get.config.vonr_enabled, Some(true));
    }

    #[test]
    fn test_imss_sip_and_reg_mgr_config_codecs() {
        let sip_req = encode_imss_get_sip_config(0x0020);
        let (hdr, _) = decode_ims_frame(&sip_req).unwrap();
        assert_eq!(hdr.msg_id, QMI_IMSS_GET_IMS_SIP_CONFIG);

        let mut sip_resp = TlvBuilder::with_capacity(QMI_CTRL_RESP, 0x0020, QMI_IMSS_GET_IMS_SIP_CONFIG, 64);
        push_qmi_result(&mut sip_resp, QMI_RESULT_SUCCESS, 0);
        sip_resp
            .push_u8(0x10, ImssSettingsResp::NoErr.to_u8())
            .push_u16(0x11, 5060)
            .push_u32(0x12, 3600)
            .push_u32(0x13, 600)
            .push_u32(0x14, 500)
            .push_u32(0x15, 4000)
            .push_u32(0x16, 32000)
            .push_u8(0x17, 1)
            .push_u8(0x18, 1)
            .push_u8(0x19, 0);
        let sip_frame = sip_resp.finish();
        let (_, sip_payload) = decode_ims_frame(&sip_frame).unwrap();
        let sip = decode_imss_get_sip_config_resp(sip_payload).unwrap();
        assert_eq!(sip.sip_port, Some(5060));
        assert_eq!(sip.timer_sip_reg, Some(3600));
        assert_eq!(sip.timer_t1, Some(500));
        assert_eq!(sip.sigcomp_enabled, Some(true));
        assert_eq!(sip.keepalive_enabled, Some(true));
        assert_eq!(sip.nat_rport_enabled, Some(false));

        let reg_req = encode_imss_get_reg_mgr_config(0x0021);
        let (reg_hdr, _) = decode_ims_frame(&reg_req).unwrap();
        assert_eq!(reg_hdr.msg_id, QMI_IMSS_GET_IMS_REG_MGR_CONFIG);

        let mut reg_resp =
            TlvBuilder::with_capacity(QMI_CTRL_RESP, 0x0021, QMI_IMSS_GET_IMS_REG_MGR_CONFIG, 48);
        push_qmi_result(&mut reg_resp, QMI_RESULT_SUCCESS, 0);
        reg_resp
            .push_u8(0x10, 0)
            .push_u16(0x11, 5060)
            .push_str(0x12, "2001:db8:1::10")
            .push_u8(0x13, 0);
        let reg_frame = reg_resp.finish();
        let (_, reg_payload) = decode_ims_frame(&reg_frame).unwrap();
        let reg = decode_imss_get_reg_mgr_config_resp(reg_payload).unwrap();
        assert_eq!(reg.pcscf_port, Some(5060));
        assert_eq!(reg.primary_cscf.as_deref(), Some("2001:db8:1::10"));
        assert_eq!(reg.ims_test_mode, Some(false));
    }

    #[test]
    fn test_imsa_ind_register_and_status_codecs() {
        let ind_req = encode_imsa_ind_register(0x0030, &ImsaIndRegisterConfig::default());
        let (hdr, payload) = decode_ims_frame(&ind_req).unwrap();
        assert_eq!(hdr.msg_id, QMI_IMSA_IND_REGISTER);
        assert_eq!(find_tlv(payload, 0x10), Some(&[1u8][..]));
        assert_eq!(find_tlv(payload, 0x11), Some(&[1u8][..]));
        assert_eq!(find_tlv(payload, 0x12), Some(&[1u8][..]));
        assert_eq!(find_tlv(payload, 0x13), Some(&[1u8][..]));

        // GET_REGISTRATION_STATUS request + response
        let get_reg = encode_imsa_get_registration_status(0x0031);
        assert_eq!(
            decode_ims_frame(&get_reg).unwrap().0.msg_id,
            QMI_IMSA_GET_REGISTRATION_STATUS
        );

        let mut reg_resp = TlvBuilder::with_capacity(
            QMI_CTRL_RESP,
            0x0031,
            QMI_IMSA_GET_REGISTRATION_STATUS,
            40,
        );
        push_qmi_result(&mut reg_resp, QMI_RESULT_SUCCESS, 0);
        reg_resp
            .push_u8(0x10, 1)
            .push_u32(0x12, ImsRegStatus::Registered.to_u32())
            .push_u32(0x14, ImsRatType::Wwan.to_u32());
        let reg_frame = reg_resp.finish();
        let reg = decode_imsa_get_registration_status_resp(decode_ims_frame(&reg_frame).unwrap().1)
            .unwrap();
        assert_eq!(reg.status, ImsRegStatus::Registered);
        assert_eq!(reg.network, ImsRatType::Wwan);
        assert_eq!(reg.error_code, None);

        // REGISTRATION_STATUS_IND with SIP 403 error
        let mut reg_ind = TlvBuilder::with_capacity(
            QMI_CTRL_IND,
            0x0001,
            QMI_IMSA_REGISTRATION_STATUS_IND,
            48,
        );
        reg_ind
            .push_u8(0x01, 0)
            .push_u16(0x10, 403)
            .push_u32(0x11, ImsRegStatus::NotRegistered.to_u32())
            .push_str(0x12, "Forbidden")
            .push_u32(0x13, ImsRatType::Wwan.to_u32());
        let ind_frame = reg_ind.finish();
        let decoded_ind =
            decode_imsa_registration_status_ind(decode_ims_frame(&ind_frame).unwrap().1).unwrap();
        assert_eq!(decoded_ind.status, ImsRegStatus::NotRegistered);
        assert_eq!(decoded_ind.error_code, Some(403));
        assert_eq!(decoded_ind.error_string.as_deref(), Some("Forbidden"));

        // GET_SERVICE_STATUS / SERVICE_STATUS_IND
        let get_svc = encode_imsa_get_service_status(0x0032);
        assert_eq!(
            decode_ims_frame(&get_svc).unwrap().0.msg_id,
            QMI_IMSA_GET_SERVICE_STATUS
        );

        let mut svc_ind = TlvBuilder::with_capacity(QMI_CTRL_IND, 0x0002, QMI_IMSA_SERVICE_STATUS_IND, 64);
        svc_ind
            .push_u32(0x10, ImsServiceStatus::FullService.to_u32())
            .push_u32(0x11, ImsServiceStatus::FullService.to_u32())
            .push_u32(0x12, ImsServiceStatus::FullService.to_u32())
            .push_u32(0x13, ImsRatType::Wwan.to_u32())
            .push_u32(0x14, ImsRatType::CIwlan.to_u32())
            .push_u32(0x15, ImsRatType::Wwan.to_u32())
            .push_u32(0x16, ImsServiceStatus::FullService.to_u32())
            .push_u32(0x17, ImsRatType::Wwan.to_u32());
        let svc_frame = svc_ind.finish();
        let svc = decode_imsa_service_status(decode_ims_frame(&svc_frame).unwrap().1).unwrap();
        assert_eq!(svc.voip_status, Some(ImsServiceStatus::FullService));
        assert_eq!(svc.voip_rat, Some(ImsRatType::CIwlan));
        assert_eq!(svc.vt_status, Some(ImsServiceStatus::FullService));
        assert_eq!(svc.sms_status, Some(ImsServiceStatus::FullService));
        assert_eq!(svc.ut_status, Some(ImsServiceStatus::FullService));
    }

    #[test]
    fn test_imsa_pdp_status_ind_codec() {
        let mut b = TlvBuilder::with_capacity(QMI_CTRL_IND, 0x0003, QMI_IMSA_PDP_STATUS_IND, 48);
        b.push_u8(0x01, 1)
            .push_u32(0x12, ImsRatType::Wwan.to_u32())
            .push_str(0x13, "ims")
            .push_raw(0x14, &[10, 20, 30, 40])
            .push_raw(
                0x15,
                &[
                    0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x05,
                ],
            );
        let frame = b.finish();
        let ind = decode_imsa_pdp_status_ind(decode_ims_frame(&frame).unwrap().1).unwrap();
        assert!(ind.is_connected);
        assert_eq!(ind.apn_name.as_deref(), Some("ims"));
        assert_eq!(ind.pcscf_ipv4, Some([10, 20, 30, 40]));
        assert_eq!(
            ind.pcscf_ipv6,
            Some([
                0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x05
            ])
        );
    }

    #[test]
    fn test_ims_dcm_pdp_lifecycle_and_ip_addr_codecs() {
        let req = ImsDcmPdpActivateReq::default_ims();
        let act_frame = encode_ims_dcm_pdp_activate(0x0040, &req);
        let (hdr, payload) = decode_ims_frame(&act_frame).unwrap();
        assert_eq!(hdr.msg_id, QMI_IMS_DCM_PDP_ACTIVATE);
        assert_eq!(find_tlv(payload, 0x01), Some(&b"ims"[..]));
        assert_eq!(
            find_tlv(payload, 0x02),
            Some(&ImsDcmApnType::Ims.to_u32().to_le_bytes()[..])
        );
        assert_eq!(
            find_tlv(payload, 0x03),
            Some(&ImsDcmRatType::Lte.to_u32().to_le_bytes()[..])
        );
        assert_eq!(
            find_tlv(payload, 0x04),
            Some(&ImsIpFamily::Ipv4v6.to_u32().to_le_bytes()[..])
        );

        let mut act_resp = TlvBuilder::with_capacity(QMI_CTRL_RESP, 0x0040, QMI_IMS_DCM_PDP_ACTIVATE, 24);
        push_qmi_result(&mut act_resp, QMI_RESULT_SUCCESS, 0);
        act_resp.push_u8(0x10, 7);
        let act_resp_frame = act_resp.finish();
        let decoded_act =
            decode_ims_dcm_pdp_activate_resp(decode_ims_frame(&act_resp_frame).unwrap().1).unwrap();
        assert_eq!(decoded_act.result, QMI_RESULT_SUCCESS);
        assert_eq!(decoded_act.pdp_id, Some(7));

        // GET_IP_ADDR request + response with dual-stack UE + P-CSCF addresses
        let ip_req = encode_ims_dcm_pdp_get_ip_addr(0x0041, 7, ImsIpFamily::Ipv4v6);
        let (ip_hdr, ip_req_payload) = decode_ims_frame(&ip_req).unwrap();
        assert_eq!(ip_hdr.msg_id, QMI_IMS_DCM_PDP_GET_IP_ADDR);
        assert_eq!(find_tlv(ip_req_payload, 0x01), Some(&[7u8][..]));

        let mut ip_resp = TlvBuilder::with_capacity(QMI_CTRL_RESP, 0x0041, QMI_IMS_DCM_PDP_GET_IP_ADDR, 96);
        push_qmi_result(&mut ip_resp, QMI_RESULT_SUCCESS, 0);
        ip_resp
            .push_u8(0x10, 7)
            .push_u32(0x11, ImsIpFamily::Ipv4v6.to_u32())
            .push_raw(0x12, &[100, 64, 1, 2])
            .push_raw(
                0x13,
                &[0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01],
            )
            .push_raw(0x14, &[10, 0, 0, 1, 10, 0, 0, 2])
            .push_raw(
                0x15,
                &[
                    0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
                ],
            )
            .push_u16(0x18, 1420);
        let ip_resp_frame = ip_resp.finish();
        let ip_info =
            decode_ims_dcm_pdp_get_ip_addr_resp(decode_ims_frame(&ip_resp_frame).unwrap().1)
                .unwrap();
        assert_eq!(ip_info.pdp_id, Some(7));
        assert_eq!(ip_info.ipv4_addr, Some([100, 64, 1, 2]));
        assert_eq!(ip_info.pcscf_ipv4, alloc::vec![[10, 0, 0, 1], [10, 0, 0, 2]]);
        assert_eq!(ip_info.pcscf_ipv6.len(), 1);
        assert_eq!(ip_info.mtu, Some(1420));

        // DEACTIVATE request + response
        let deact_req = encode_ims_dcm_pdp_deactivate(0x0042, 7);
        let (deact_hdr, deact_payload) = decode_ims_frame(&deact_req).unwrap();
        assert_eq!(deact_hdr.msg_id, QMI_IMS_DCM_PDP_DEACTIVATE);
        assert_eq!(find_tlv(deact_payload, 0x01), Some(&[7u8][..]));

        let mut deact_resp =
            TlvBuilder::with_capacity(QMI_CTRL_RESP, 0x0042, QMI_IMS_DCM_PDP_DEACTIVATE, 16);
        push_qmi_result(&mut deact_resp, QMI_RESULT_SUCCESS, 0);
        deact_resp.push_u8(0x10, 7);
        let deact_resp_frame = deact_resp.finish();
        let decoded_deact =
            decode_ims_dcm_pdp_deactivate_resp(decode_ims_frame(&deact_resp_frame).unwrap().1)
                .unwrap();
        assert_eq!(decoded_deact.result, QMI_RESULT_SUCCESS);
        assert_eq!(decoded_deact.pdp_id, Some(7));
    }

    #[test]
    fn test_dsds_per_slot_state_isolation_and_dispatch() {
        let mut dsds = DsdsImsState::new();

        // Slot 0: Activate IMS PDN + IPv4/IPv6 P-CSCF + Register + VoLTE/ViLTE/SMSoIP/UT
        let mut act = TlvBuilder::with_capacity(QMI_CTRL_RESP, 1, QMI_IMS_DCM_PDP_ACTIVATE, 16);
        push_qmi_result(&mut act, QMI_RESULT_SUCCESS, 0);
        act.push_u8(0x10, 3);
        let ev = dsds.dispatch_frame(0, QMI_SVC_IMS_DCM, &act.finish());
        assert!(matches!(ev, Some(ImsEvent::DcmPdpActivated(_))));

        let mut ip = TlvBuilder::with_capacity(QMI_CTRL_RESP, 2, QMI_IMS_DCM_PDP_GET_IP_ADDR, 64);
        push_qmi_result(&mut ip, QMI_RESULT_SUCCESS, 0);
        ip.push_u8(0x10, 3)
            .push_u32(0x11, ImsIpFamily::Ipv4v6.to_u32())
            .push_raw(0x12, &[10, 10, 1, 5])
            .push_raw(0x14, &[10, 10, 0, 1])
            .push_str(0x15, "2001:db8::99")
            .push_u16(0x18, 1500);
        let ev = dsds.dispatch_frame(0, QMI_SVC_IMS_DCM, &ip.finish());
        assert!(matches!(ev, Some(ImsEvent::DcmIpAddressUpdated(_))));

        let mut reg = TlvBuilder::with_capacity(QMI_CTRL_IND, 1, QMI_IMSA_REGISTRATION_STATUS_IND, 24);
        reg.push_u8(0x01, 1)
            .push_u32(0x11, ImsRegStatus::Registered.to_u32())
            .push_u32(0x13, ImsRatType::Wwan.to_u32());
        let ev = dsds.dispatch_frame(0, QMI_SVC_IMSA, &reg.finish());
        assert!(matches!(ev, Some(ImsEvent::RegistrationChanged(_))));

        let mut svc = TlvBuilder::with_capacity(QMI_CTRL_IND, 2, QMI_IMSA_SERVICE_STATUS_IND, 48);
        svc.push_u32(0x10, ImsServiceStatus::FullService.to_u32())
            .push_u32(0x11, ImsServiceStatus::FullService.to_u32())
            .push_u32(0x12, ImsServiceStatus::FullService.to_u32())
            .push_u32(0x16, ImsServiceStatus::FullService.to_u32());
        let ev = dsds.dispatch_frame(0, QMI_SVC_IMSA, &svc.finish());
        assert!(matches!(ev, Some(ImsEvent::ServiceStatusChanged(_))));

        // Verify Slot 0 is fully ready while Slot 1 remains completely isolated
        let s0 = dsds.slot(0).unwrap();
        assert!(s0.is_pdp_connected());
        assert!(s0.is_ims_registered());
        assert!(s0.is_volte_ready());
        assert!(s0.is_vilte_ready());
        assert!(s0.is_smsoip_ready());
        assert!(s0.is_ut_ready());
        assert_eq!(s0.pcscf_ipv4, alloc::vec![[10, 10, 0, 1]]);
        assert_eq!(s0.pcscf_ipv6.len(), 1);
        assert_eq!(s0.pdp_mtu, Some(1500));

        let s1 = dsds.slot(1).unwrap();
        assert!(!s1.is_pdp_connected());
        assert!(!s1.is_ims_registered());
        assert!(!s1.is_volte_ready());
        assert!(s1.pcscf_ipv4.is_empty());
        assert_eq!(dsds.active_volte_count(), 1);

        // Deregistering Slot 0 clears VoLTE/ViLTE/SMSoIP/UT readiness
        let mut dereg = TlvBuilder::with_capacity(QMI_CTRL_IND, 3, QMI_IMSA_REGISTRATION_STATUS_IND, 16);
        dereg
            .push_u8(0x01, 0)
            .push_u32(0x11, ImsRegStatus::NotRegistered.to_u32());
        dsds.dispatch_frame(0, QMI_SVC_IMSA, &dereg.finish());
        assert!(!dsds.slot(0).unwrap().is_volte_ready());
        assert!(!dsds.slot(0).unwrap().is_vilte_ready());
        assert_eq!(dsds.active_volte_count(), 0);

        // Out-of-bounds slot returns None
        assert_eq!(dsds.slot(2), None);
        assert_eq!(dsds.dispatch_frame(2, QMI_SVC_IMSA, &[]), None);
    }

    #[test]
    fn test_error_responses_and_malformed_frames() {
        // Truncated frame (< 7 bytes)
        assert!(decode_ims_frame(&[0x02, 0x01, 0x00]).is_none());
        // Declared TLV length larger than buffer
        assert!(decode_ims_frame(&[0x02, 0x01, 0x00, 0x20, 0x00, 0x10, 0x00, 0x01]).is_none());

        // Non-zero QMI result returns None on getters
        let mut err_resp =
            TlvBuilder::with_capacity(QMI_CTRL_RESP, 0x0055, QMI_IMSS_GET_IMS_SIP_CONFIG, 8);
        push_qmi_result(&mut err_resp, 0x0001, 0x0003);
        let err_frame = err_resp.finish();
        assert!(decode_imss_get_sip_config_resp(decode_ims_frame(&err_frame).unwrap().1).is_none());

        // IPv4 / IPv6 parser edge cases
        assert_eq!(parse_ipv4_str("192.168.1.1"), Some([192, 168, 1, 1]));
        assert_eq!(parse_ipv4_str("256.0.0.1"), None);
        assert_eq!(parse_ipv4_str("1.2.3"), None);
        assert_eq!(
            parse_ipv6_str("[2001:db8::1]"),
            Some([
                0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01
            ])
        );
        assert_eq!(parse_ipv6_str("2001::db8::1"), None);
        assert_eq!(parse_ipv6_str(""), None);
    }
}
