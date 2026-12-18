// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 The Yasvara Project

//! RFC 3261 SIP request/response parser and serializer with 3GPP IMS extensions
//! (RFC 3262 PRACK, RFC 3311 UPDATE, RFC 3329 Security Agreement, RFC 3455/7315
//! P-Headers, RFC 3265 SUBSCRIBE/NOTIFY, RFC 3428 MESSAGE for SMSoIP).

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;

/// SIP version string per RFC 3261.
pub const SIP_VERSION: &str = "SIP/2.0";

/// Errors produced while parsing SIP messages or structured headers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SipError {
    EmptyMessage,
    InvalidStartLine,
    InvalidVersion,
    InvalidStatusCode,
    InvalidHeader(String),
    InvalidHeaderValue(String),
    InvalidContentLength,
    TruncatedBody { expected: usize, actual: usize },
    InvalidUtf8,
}

impl fmt::Display for SipError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyMessage => write!(f, "empty SIP message"),
            Self::InvalidStartLine => write!(f, "invalid SIP start line"),
            Self::InvalidVersion => write!(f, "invalid SIP version (expected SIP/2.0)"),
            Self::InvalidStatusCode => write!(f, "invalid SIP status code"),
            Self::InvalidHeader(h) => write!(f, "invalid SIP header: {h}"),
            Self::InvalidHeaderValue(v) => write!(f, "invalid SIP header value: {v}"),
            Self::InvalidContentLength => write!(f, "invalid Content-Length header"),
            Self::TruncatedBody { expected, actual } => {
                write!(f, "truncated body: expected {expected} bytes, got {actual}")
            }
            Self::InvalidUtf8 => write!(f, "SIP headers contain invalid UTF-8"),
        }
    }
}

/// SIP request method (RFC 3261 + IMS extensions).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Method {
    Register,
    Invite,
    Prack,
    Update,
    Ack,
    Bye,
    Cancel,
    Message,
    Subscribe,
    Notify,
    Options,
    Info,
    Refer,
    Extension(String),
}

impl Method {
    pub fn parse(s: &str) -> Self {
        match s {
            "REGISTER" => Self::Register,
            "INVITE" => Self::Invite,
            "PRACK" => Self::Prack,
            "UPDATE" => Self::Update,
            "ACK" => Self::Ack,
            "BYE" => Self::Bye,
            "CANCEL" => Self::Cancel,
            "MESSAGE" => Self::Message,
            "SUBSCRIBE" => Self::Subscribe,
            "NOTIFY" => Self::Notify,
            "OPTIONS" => Self::Options,
            "INFO" => Self::Info,
            "REFER" => Self::Refer,
            other => Self::Extension(other.to_string()),
        }
    }

    pub fn as_str(&self) -> &str {
        match self {
            Self::Register => "REGISTER",
            Self::Invite => "INVITE",
            Self::Prack => "PRACK",
            Self::Update => "UPDATE",
            Self::Ack => "ACK",
            Self::Bye => "BYE",
            Self::Cancel => "CANCEL",
            Self::Message => "MESSAGE",
            Self::Subscribe => "SUBSCRIBE",
            Self::Notify => "NOTIFY",
            Self::Options => "OPTIONS",
            Self::Info => "INFO",
            Self::Refer => "REFER",
            Self::Extension(s) => s.as_str(),
        }
    }
}

impl fmt::Display for Method {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Common SIP status codes used in VoLTE/ViLTE/IMS signaling.
pub mod status {
    pub const TRYING: u16 = 100;
    pub const RINGING: u16 = 180;
    pub const SESSION_PROGRESS: u16 = 183;
    pub const OK: u16 = 200;
    pub const ACCEPTED: u16 = 202;
    pub const BAD_REQUEST: u16 = 400;
    pub const UNAUTHORIZED: u16 = 401;
    pub const FORBIDDEN: u16 = 403;
    pub const NOT_FOUND: u16 = 404;
    pub const METHOD_NOT_ALLOWED: u16 = 405;
    pub const PROXY_AUTH_REQUIRED: u16 = 407;
    pub const REQUEST_TIMEOUT: u16 = 408;
    pub const INTERVAL_TOO_BRIEF: u16 = 423;
    pub const TEMPORARILY_UNAVAILABLE: u16 = 480;
    pub const CALL_DOES_NOT_EXIST: u16 = 481;
    pub const BUSY_HERE: u16 = 486;
    pub const REQUEST_TERMINATED: u16 = 487;
    pub const NOT_ACCEPTABLE_HERE: u16 = 488;
    pub const REQUEST_PENDING: u16 = 491;
    pub const SERVER_INTERNAL_ERROR: u16 = 500;
    pub const SERVICE_UNAVAILABLE: u16 = 503;
    pub const SERVER_TIMEOUT: u16 = 504;
    pub const PRECONDITION_FAILURE: u16 = 580;
    pub const DECLINE: u16 = 603;

    /// Canonical default reason phrase for standard status codes.
    pub fn default_reason(code: u16) -> &'static str {
        match code {
            TRYING => "Trying",
            RINGING => "Ringing",
            SESSION_PROGRESS => "Session Progress",
            OK => "OK",
            ACCEPTED => "Accepted",
            BAD_REQUEST => "Bad Request",
            UNAUTHORIZED => "Unauthorized",
            FORBIDDEN => "Forbidden",
            NOT_FOUND => "Not Found",
            METHOD_NOT_ALLOWED => "Method Not Allowed",
            PROXY_AUTH_REQUIRED => "Proxy Authentication Required",
            REQUEST_TIMEOUT => "Request Timeout",
            INTERVAL_TOO_BRIEF => "Interval Too Brief",
            TEMPORARILY_UNAVAILABLE => "Temporarily Unavailable",
            CALL_DOES_NOT_EXIST => "Call/Transaction Does Not Exist",
            BUSY_HERE => "Busy Here",
            REQUEST_TERMINATED => "Request Terminated",
            NOT_ACCEPTABLE_HERE => "Not Acceptable Here",
            REQUEST_PENDING => "Request Pending",
            SERVER_INTERNAL_ERROR => "Server Internal Error",
            SERVICE_UNAVAILABLE => "Service Unavailable",
            SERVER_TIMEOUT => "Server Time-out",
            PRECONDITION_FAILURE => "Precondition Failure",
            DECLINE => "Decline",
            _ => "Unknown",
        }
    }
}

/// A single SIP header name-value pair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    pub name: String,
    pub value: String,
}

impl Header {
    pub fn new(name: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            value: value.into(),
        }
    }
}

/// Expand RFC 3261/3265/3515 compact single-character header names to canonical names.
pub fn expand_compact_header_name(name: &str) -> &str {
    if name.len() == 1 {
        match name.as_bytes()[0].to_ascii_lowercase() {
            b'v' => "Via",
            b'f' => "From",
            b't' => "To",
            b'i' => "Call-ID",
            b'm' => "Contact",
            b'l' => "Content-Length",
            b'c' => "Content-Type",
            b'e' => "Content-Encoding",
            b's' => "Subject",
            b'k' => "Supported",
            b'o' => "Event",
            b'u' => "Allow-Events",
            b'r' => "Refer-To",
            b'x' => "Session-Expires",
            _ => name,
        }
    } else {
        name
    }
}

/// Collection of SIP headers with case-insensitive and compact-form lookup helpers.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Headers {
    inner: Vec<Header>,
}

impl Headers {
    pub fn new() -> Self {
        Self { inner: Vec::new() }
    }

    pub fn push(&mut self, name: impl Into<String>, value: impl Into<String>) {
        self.inner.push(Header::new(name, value));
    }

    /// Replace all existing occurrences of `name` (case-insensitive) or append if absent.
    pub fn set(&mut self, name: impl Into<String>, value: impl Into<String>) {
        let name_s = name.into();
        let mut val_opt = Some(value.into());
        let canon = expand_compact_header_name(&name_s);
        self.inner.retain_mut(|h| {
            if expand_compact_header_name(&h.name).eq_ignore_ascii_case(canon) {
                if let Some(v) = val_opt.take() {
                    h.name = name_s.clone();
                    h.value = v;
                    true
                } else {
                    false
                }
            } else {
                true
            }
        });
        if let Some(v) = val_opt {
            self.inner.push(Header::new(name_s, v));
        }
    }

    /// Remove all headers matching `name` (case-insensitive).
    pub fn remove(&mut self, name: &str) {
        let canon = expand_compact_header_name(name);
        self.inner
            .retain(|h| !expand_compact_header_name(&h.name).eq_ignore_ascii_case(canon));
    }

    /// Get the first value matching `name` (case-insensitive, compact-aware).
    pub fn get(&self, name: &str) -> Option<&str> {
        let canon = expand_compact_header_name(name);
        self.inner
            .iter()
            .find(|h| expand_compact_header_name(&h.name).eq_ignore_ascii_case(canon))
            .map(|h| h.value.as_str())
    }

    /// Get all header values matching `name` (case-insensitive, compact-aware).
    pub fn get_all<'a>(&'a self, name: &'a str) -> Vec<&'a str> {
        let canon = expand_compact_header_name(name);
        self.inner
            .iter()
            .filter(|h| expand_compact_header_name(&h.name).eq_ignore_ascii_case(canon))
            .map(|h| h.value.as_str())
            .collect()
    }

    pub fn iter(&self) -> core::slice::Iter<'_, Header> {
        self.inner.iter()
    }

    pub fn as_slice(&self) -> &[Header] {
        &self.inner
    }

    /// Parse all `Supported` option tags (e.g., `precondition`, `100rel`, `timer`).
    pub fn supported_tags(&self) -> Vec<String> {
        split_csv_headers(&self.get_all("Supported"))
    }

    /// Check if a specific option tag is listed in `Supported`.
    pub fn supports(&self, tag: &str) -> bool {
        self.supported_tags()
            .iter()
            .any(|t| t.eq_ignore_ascii_case(tag))
    }

    /// Parse all `Require` option tags.
    pub fn require_tags(&self) -> Vec<String> {
        split_csv_headers(&self.get_all("Require"))
    }

    /// Check if a specific option tag is listed in `Require`.
    pub fn requires(&self, tag: &str) -> bool {
        self.require_tags()
            .iter()
            .any(|t| t.eq_ignore_ascii_case(tag))
    }

    /// Parse `P-Associated-URI` entries (RFC 3455 / RFC 7315).
    pub fn p_associated_uris(&self) -> Vec<NameAddr> {
        parse_name_addr_list(&self.get_all("P-Associated-URI"))
    }

    /// Parse `Service-Route` entries (RFC 3608).
    pub fn service_routes(&self) -> Vec<NameAddr> {
        parse_name_addr_list(&self.get_all("Service-Route"))
    }

    /// Parse `Record-Route` entries.
    pub fn record_routes(&self) -> Vec<NameAddr> {
        parse_name_addr_list(&self.get_all("Record-Route"))
    }

    /// Get `P-Access-Network-Info` structured header if present.
    pub fn p_access_network_info(&self) -> Option<PAccessNetworkInfo> {
        self.get("P-Access-Network-Info")
            .and_then(|v| PAccessNetworkInfo::parse(v).ok())
    }

    /// Get `P-Preferred-Identity` if present.
    pub fn p_preferred_identity(&self) -> Option<NameAddr> {
        self.get("P-Preferred-Identity")
            .and_then(|v| NameAddr::parse(v).ok())
    }

    /// Parse `Security-Client` mechanisms (RFC 3329).
    pub fn security_client(&self) -> Vec<SecurityMechanism> {
        parse_security_mechanisms(&self.get_all("Security-Client"))
    }

    /// Parse `Security-Server` mechanisms (RFC 3329).
    pub fn security_server(&self) -> Vec<SecurityMechanism> {
        parse_security_mechanisms(&self.get_all("Security-Server"))
    }

    /// Parse `Security-Verify` mechanisms (RFC 3329).
    pub fn security_verify(&self) -> Vec<SecurityMechanism> {
        parse_security_mechanisms(&self.get_all("Security-Verify"))
    }

    /// Parse `CSeq` header.
    pub fn cseq(&self) -> Result<CSeq, SipError> {
        let v = self
            .get("CSeq")
            .ok_or_else(|| SipError::InvalidHeader("missing CSeq".into()))?;
        CSeq::parse(v)
    }

    /// Parse top-most `Via` header.
    pub fn top_via(&self) -> Result<Via, SipError> {
        let v = self
            .get("Via")
            .ok_or_else(|| SipError::InvalidHeader("missing Via".into()))?;
        // A Via header line may contain comma-separated Via values; take the first.
        let first = v.split(',').next().unwrap_or(v).trim();
        Via::parse(first)
    }

    /// Parse `From` header.
    pub fn from(&self) -> Result<NameAddr, SipError> {
        let v = self
            .get("From")
            .ok_or_else(|| SipError::InvalidHeader("missing From".into()))?;
        NameAddr::parse(v)
    }

    /// Parse `To` header.
    pub fn to(&self) -> Result<NameAddr, SipError> {
        let v = self
            .get("To")
            .ok_or_else(|| SipError::InvalidHeader("missing To".into()))?;
        NameAddr::parse(v)
    }

    /// Get `Call-ID` value.
    pub fn call_id(&self) -> Option<&str> {
        self.get("Call-ID")
    }

    /// Parse `RSeq` value (RFC 3262 reliable provisional responses).
    pub fn rseq(&self) -> Option<u32> {
        self.get("RSeq").and_then(|v| v.trim().parse::<u32>().ok())
    }

    /// Parse `RAck` header (RFC 3262 PRACK).
    pub fn rack(&self) -> Option<RAck> {
        self.get("RAck").and_then(|v| RAck::parse(v).ok())
    }

    /// Parse `Expires` value in seconds.
    pub fn expires(&self) -> Option<u32> {
        self.get("Expires")
            .and_then(|v| v.trim().parse::<u32>().ok())
    }
}

/// Parsed `CSeq` header: `<seq> <METHOD>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CSeq {
    pub seq: u32,
    pub method: Method,
}

impl CSeq {
    pub fn new(seq: u32, method: Method) -> Self {
        Self { seq, method }
    }

    pub fn parse(input: &str) -> Result<Self, SipError> {
        let mut parts = input.split_whitespace();
        let seq_s = parts
            .next()
            .ok_or_else(|| SipError::InvalidHeaderValue(input.to_string()))?;
        let method_s = parts
            .next()
            .ok_or_else(|| SipError::InvalidHeaderValue(input.to_string()))?;
        let seq = seq_s
            .parse::<u32>()
            .map_err(|_| SipError::InvalidHeaderValue(input.to_string()))?;
        Ok(Self {
            seq,
            method: Method::parse(method_s),
        })
    }
}

impl fmt::Display for CSeq {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.seq, self.method)
    }
}

/// Parsed `RAck` header (RFC 3262): `<rseq> <cseq> <METHOD>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RAck {
    pub rseq: u32,
    pub cseq: u32,
    pub method: Method,
}

impl RAck {
    pub fn new(rseq: u32, cseq: u32, method: Method) -> Self {
        Self { rseq, cseq, method }
    }

    pub fn parse(input: &str) -> Result<Self, SipError> {
        let mut parts = input.split_whitespace();
        let rseq = parts
            .next()
            .ok_or_else(|| SipError::InvalidHeaderValue(input.to_string()))?
            .parse::<u32>()
            .map_err(|_| SipError::InvalidHeaderValue(input.to_string()))?;
        let cseq = parts
            .next()
            .ok_or_else(|| SipError::InvalidHeaderValue(input.to_string()))?
            .parse::<u32>()
            .map_err(|_| SipError::InvalidHeaderValue(input.to_string()))?;
        let method = Method::parse(
            parts
                .next()
                .ok_or_else(|| SipError::InvalidHeaderValue(input.to_string()))?,
        );
        Ok(Self { rseq, cseq, method })
    }
}

impl fmt::Display for RAck {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {} {}", self.rseq, self.cseq, self.method)
    }
}

/// Parsed `Via` header (RFC 3261 Section 20.42).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Via {
    pub transport: String,
    pub sent_by: String,
    pub branch: Option<String>,
    pub params: Vec<(String, Option<String>)>,
}

impl Via {
    pub fn new(transport: impl Into<String>, sent_by: impl Into<String>, branch: impl Into<String>) -> Self {
        let b = branch.into();
        Self {
            transport: transport.into(),
            sent_by: sent_by.into(),
            branch: Some(b),
            params: Vec::new(),
        }
    }

    pub fn parse(input: &str) -> Result<Self, SipError> {
        let trimmed = input.trim();
        let mut ws = trimmed.splitn(2, char::is_whitespace);
        let proto = ws
            .next()
            .ok_or_else(|| SipError::InvalidHeaderValue(input.to_string()))?;
        let rest = ws
            .next()
            .ok_or_else(|| SipError::InvalidHeaderValue(input.to_string()))?
            .trim();

        let transport = proto
            .strip_prefix("SIP/2.0/")
            .ok_or_else(|| SipError::InvalidHeaderValue(input.to_string()))?
            .to_string();

        let mut semi = rest.split(';');
        let sent_by = semi
            .next()
            .ok_or_else(|| SipError::InvalidHeaderValue(input.to_string()))?
            .trim()
            .to_string();

        let mut branch = None;
        let mut params = Vec::new();
        for p in semi {
            let p = p.trim();
            if p.is_empty() {
                continue;
            }
            if let Some((k, v)) = p.split_once('=') {
                let k_t = k.trim();
                let v_t = v.trim();
                if k_t.eq_ignore_ascii_case("branch") {
                    branch = Some(v_t.to_string());
                } else {
                    params.push((k_t.to_string(), Some(v_t.to_string())));
                }
            } else {
                params.push((p.to_string(), None));
            }
        }

        Ok(Self {
            transport,
            sent_by,
            branch,
            params,
        })
    }
}

impl fmt::Display for Via {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SIP/2.0/{} {}", self.transport, self.sent_by)?;
        if let Some(ref b) = self.branch {
            write!(f, ";branch={b}")?;
        }
        for (k, v) in &self.params {
            match v {
                Some(val) => write!(f, ";{k}={val}")?,
                None => write!(f, ";{k}")?,
            }
        }
        Ok(())
    }
}

/// Parsed SIP name-addr / addr-spec header (From, To, Contact, Route, P-Associated-URI, etc.).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NameAddr {
    pub display_name: Option<String>,
    pub uri: String,
    pub params: Vec<(String, Option<String>)>,
}

impl NameAddr {
    pub fn new(uri: impl Into<String>) -> Self {
        Self {
            display_name: None,
            uri: uri.into(),
            params: Vec::new(),
        }
    }

    pub fn with_tag(uri: impl Into<String>, tag: impl Into<String>) -> Self {
        let mut na = Self::new(uri);
        na.set_param("tag", Some(tag.into()));
        na
    }

    pub fn tag(&self) -> Option<&str> {
        self.param("tag")
    }

    pub fn param(&self, key: &str) -> Option<&str> {
        self.params
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(key))
            .and_then(|(_, v)| v.as_deref())
    }

    pub fn set_param(&mut self, key: impl Into<String>, val: Option<String>) {
        let k = key.into();
        if let Some((_, existing)) = self
            .params
            .iter_mut()
            .find(|(ek, _)| ek.eq_ignore_ascii_case(&k))
        {
            *existing = val;
        } else {
            self.params.push((k, val));
        }
    }

    pub fn parse(input: &str) -> Result<Self, SipError> {
        let s = input.trim();
        if s.is_empty() {
            return Err(SipError::InvalidHeaderValue(input.to_string()));
        }

        if let Some(lt) = s.find('<') {
            let gt = s[lt + 1..]
                .find('>')
                .map(|i| lt + 1 + i)
                .ok_or_else(|| SipError::InvalidHeaderValue(input.to_string()))?;

            let disp_raw = s[..lt].trim();
            let display_name = if disp_raw.is_empty() {
                None
            } else {
                Some(unquote(disp_raw).to_string())
            };
            let uri = s[lt + 1..gt].trim().to_string();
            let params = parse_semicolon_params(&s[gt + 1..]);
            Ok(Self {
                display_name,
                uri,
                params,
            })
        } else {
            // Bare addr-spec: `sip:user@host;tag=123`
            let mut parts = s.splitn(2, ';');
            let uri = parts
                .next()
                .ok_or_else(|| SipError::InvalidHeaderValue(input.to_string()))?
                .trim()
                .to_string();
            let params = parts.next().map(parse_semicolon_params).unwrap_or_default();
            Ok(Self {
                display_name: None,
                uri,
                params,
            })
        }
    }
}

impl fmt::Display for NameAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(ref disp) = self.display_name {
            write!(f, "\"{disp}\" ")?;
        }
        write!(f, "<{}>", self.uri)?;
        for (k, v) in &self.params {
            match v {
                Some(val) => write!(f, ";{k}={val}")?,
                None => write!(f, ";{k}")?,
            }
        }
        Ok(())
    }
}

/// IMS `P-Access-Network-Info` header (3GPP TS 24.229 / RFC 7315).
/// Example: `3GPP-E-UTRAN-FDD; utran-cell-id-3gpp=5101000010001234`
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PAccessNetworkInfo {
    pub access_type: String,
    pub params: Vec<(String, Option<String>)>,
}

impl PAccessNetworkInfo {
    pub fn new(access_type: impl Into<String>) -> Self {
        Self {
            access_type: access_type.into(),
            params: Vec::new(),
        }
    }

    pub fn e_utran_fdd(cell_id_3gpp: impl Into<String>) -> Self {
        let mut p = Self::new("3GPP-E-UTRAN-FDD");
        p.params
            .push(("utran-cell-id-3gpp".into(), Some(cell_id_3gpp.into())));
        p
    }

    pub fn nr_fdd(cell_id_3gpp: impl Into<String>) -> Self {
        let mut p = Self::new("3GPP-NR-FDD");
        p.params
            .push(("utran-cell-id-3gpp".into(), Some(cell_id_3gpp.into())));
        p
    }

    pub fn parse(input: &str) -> Result<Self, SipError> {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return Err(SipError::InvalidHeaderValue(input.to_string()));
        }
        let mut parts = trimmed.splitn(2, ';');
        let access_type = parts.next().unwrap().trim().to_string();
        let params = parts.next().map(parse_semicolon_params).unwrap_or_default();
        Ok(Self {
            access_type,
            params,
        })
    }

    pub fn param(&self, key: &str) -> Option<&str> {
        self.params
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(key))
            .and_then(|(_, v)| v.as_deref())
    }
}

impl fmt::Display for PAccessNetworkInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.access_type)?;
        for (k, v) in &self.params {
            match v {
                Some(val) => write!(f, "; {k}={val}")?,
                None => write!(f, "; {k}")?,
            }
        }
        Ok(())
    }
}

/// RFC 3329 Security Mechanism entry used in `Security-Client`, `Security-Server`,
/// and `Security-Verify` headers (3GPP IMS IPsec-3GPP AKA security agreement).
/// Example: `ipsec-3gpp; alg=hmac-sha-1-96; ealg=aes-cbc; prot=esp; mod=trans; spi-c=1001; spi-s=1002; port-c=5062; port-s=5064; q=0.5`
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecurityMechanism {
    pub mechanism_name: String,
    pub params: Vec<(String, Option<String>)>,
}

impl SecurityMechanism {
    pub fn ipsec_3gpp(
        alg: &str,
        ealg: &str,
        spi_c: u32,
        spi_s: u32,
        port_c: u16,
        port_s: u16,
    ) -> Self {
        Self {
            mechanism_name: "ipsec-3gpp".to_string(),
            params: alloc::vec![
                ("alg".into(), Some(alg.into())),
                ("ealg".into(), Some(ealg.into())),
                ("prot".into(), Some("esp".into())),
                ("mod".into(), Some("trans".into())),
                ("spi-c".into(), Some(format!("{spi_c}"))),
                ("spi-s".into(), Some(format!("{spi_s}"))),
                ("port-c".into(), Some(format!("{port_c}"))),
                ("port-s".into(), Some(format!("{port_s}"))),
            ],
        }
    }

    pub fn parse(input: &str) -> Result<Self, SipError> {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return Err(SipError::InvalidHeaderValue(input.to_string()));
        }
        let mut parts = trimmed.splitn(2, ';');
        let mechanism_name = parts.next().unwrap().trim().to_string();
        let params = parts.next().map(parse_semicolon_params).unwrap_or_default();
        Ok(Self {
            mechanism_name,
            params,
        })
    }

    pub fn param(&self, key: &str) -> Option<&str> {
        self.params
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(key))
            .and_then(|(_, v)| v.as_deref())
    }

    pub fn spi_c(&self) -> Option<u32> {
        self.param("spi-c").and_then(|v| v.parse::<u32>().ok())
    }

    pub fn spi_s(&self) -> Option<u32> {
        self.param("spi-s").and_then(|v| v.parse::<u32>().ok())
    }

    pub fn port_c(&self) -> Option<u16> {
        self.param("port-c").and_then(|v| v.parse::<u16>().ok())
    }

    pub fn port_s(&self) -> Option<u16> {
        self.param("port-s").and_then(|v| v.parse::<u16>().ok())
    }
}

impl fmt::Display for SecurityMechanism {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.mechanism_name)?;
        for (k, v) in &self.params {
            match v {
                Some(val) => write!(f, "; {k}={val}")?,
                None => write!(f, "; {k}")?,
            }
        }
        Ok(())
    }
}

/// A SIP request message (RFC 3261 Section 7.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SipRequest {
    pub method: Method,
    pub uri: String,
    pub headers: Headers,
    pub body: Vec<u8>,
}

impl SipRequest {
    pub fn new(method: Method, uri: impl Into<String>) -> Self {
        Self {
            method,
            uri: uri.into(),
            headers: Headers::new(),
            body: Vec::new(),
        }
    }

    pub fn with_body(mut self, content_type: &str, body: Vec<u8>) -> Self {
        self.headers.set("Content-Type", content_type);
        self.headers
            .set("Content-Length", format!("{}", body.len()));
        self.body = body;
        self
    }

    /// Serialize this request into wire-format bytes with CRLF line endings
    /// and an accurate `Content-Length` header.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = String::new();
        out.push_str(self.method.as_str());
        out.push(' ');
        out.push_str(&self.uri);
        out.push(' ');
        out.push_str(SIP_VERSION);
        out.push_str("\r\n");

        let mut wrote_cl = false;
        for h in self.headers.iter() {
            if expand_compact_header_name(&h.name).eq_ignore_ascii_case("Content-Length") {
                if !wrote_cl {
                    out.push_str(&format!("Content-Length: {}\r\n", self.body.len()));
                    wrote_cl = true;
                }
            } else {
                out.push_str(&h.name);
                out.push_str(": ");
                out.push_str(&h.value);
                out.push_str("\r\n");
            }
        }
        if !wrote_cl {
            out.push_str(&format!("Content-Length: {}\r\n", self.body.len()));
        }
        out.push_str("\r\n");

        let mut bytes = out.into_bytes();
        bytes.extend_from_slice(&self.body);
        bytes
    }
}

/// A SIP response message (RFC 3261 Section 7.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SipResponse {
    pub status_code: u16,
    pub reason_phrase: String,
    pub headers: Headers,
    pub body: Vec<u8>,
}

impl SipResponse {
    pub fn new(status_code: u16, reason_phrase: impl Into<String>) -> Self {
        Self {
            status_code,
            reason_phrase: reason_phrase.into(),
            headers: Headers::new(),
            body: Vec::new(),
        }
    }

    pub fn with_default_reason(status_code: u16) -> Self {
        Self::new(status_code, status::default_reason(status_code))
    }

    pub fn with_body(mut self, content_type: &str, body: Vec<u8>) -> Self {
        self.headers.set("Content-Type", content_type);
        self.headers
            .set("Content-Length", format!("{}", body.len()));
        self.body = body;
        self
    }

    pub fn is_provisional(&self) -> bool {
        (100..200).contains(&self.status_code)
    }

    pub fn is_success(&self) -> bool {
        (200..300).contains(&self.status_code)
    }

    pub fn is_final(&self) -> bool {
        self.status_code >= 200
    }

    /// Serialize this response into wire-format bytes with CRLF line endings
    /// and an accurate `Content-Length` header.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = String::new();
        out.push_str(SIP_VERSION);
        out.push(' ');
        out.push_str(&format!("{} {}\r\n", self.status_code, self.reason_phrase));

        let mut wrote_cl = false;
        for h in self.headers.iter() {
            if expand_compact_header_name(&h.name).eq_ignore_ascii_case("Content-Length") {
                if !wrote_cl {
                    out.push_str(&format!("Content-Length: {}\r\n", self.body.len()));
                    wrote_cl = true;
                }
            } else {
                out.push_str(&h.name);
                out.push_str(": ");
                out.push_str(&h.value);
                out.push_str("\r\n");
            }
        }
        if !wrote_cl {
            out.push_str(&format!("Content-Length: {}\r\n", self.body.len()));
        }
        out.push_str("\r\n");

        let mut bytes = out.into_bytes();
        bytes.extend_from_slice(&self.body);
        bytes
    }
}

/// Top-level SIP message enum.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SipMessage {
    Request(SipRequest),
    Response(SipResponse),
}

impl SipMessage {
    /// Parse a SIP request or response from raw bytes.
    pub fn parse(raw: &[u8]) -> Result<Self, SipError> {
        if raw.is_empty() {
            return Err(SipError::EmptyMessage);
        }

        // Locate header/body separator (`\r\n\r\n` or `\n\n`).
        let (header_bytes, body_bytes) = if let Some(pos) = find_subslice(raw, b"\r\n\r\n") {
            (&raw[..pos], &raw[pos + 4..])
        } else if let Some(pos) = find_subslice(raw, b"\n\n") {
            (&raw[..pos], &raw[pos + 2..])
        } else {
            (raw, &[][..])
        };

        let header_str = core::str::from_utf8(header_bytes).map_err(|_| SipError::InvalidUtf8)?;
        let mut raw_lines = header_str.lines();

        // Skip leading empty lines per RFC 3261 Section 7.5 (CRLF keepalives).
        let start_line = loop {
            match raw_lines.next() {
                Some(line) => {
                    let t = line.trim_end_matches('\r');
                    if !t.is_empty() {
                        break t;
                    }
                }
                None => return Err(SipError::EmptyMessage),
            }
        };

        // Parse headers, unfolding obs-fold continuation lines (leading SP or HTAB).
        let mut headers = Headers::new();
        for line in raw_lines {
            let line = line.trim_end_matches('\r');
            if line.is_empty() {
                continue;
            }
            if line.starts_with(' ') || line.starts_with('\t') {
                if let Some(last) = headers.inner.last_mut() {
                    last.value.push(' ');
                    last.value.push_str(line.trim());
                } else {
                    return Err(SipError::InvalidHeader(line.to_string()));
                }
            } else {
                let (name, val) = line
                    .split_once(':')
                    .ok_or_else(|| SipError::InvalidHeader(line.to_string()))?;
                let name_t = name.trim();
                if name_t.is_empty() {
                    return Err(SipError::InvalidHeader(line.to_string()));
                }
                headers.push(name_t, val.trim());
            }
        }

        // Enforce Content-Length if present.
        let body = if let Some(cl_str) = headers.get("Content-Length") {
            let cl = cl_str
                .trim()
                .parse::<usize>()
                .map_err(|_| SipError::InvalidContentLength)?;
            if body_bytes.len() < cl {
                return Err(SipError::TruncatedBody {
                    expected: cl,
                    actual: body_bytes.len(),
                });
            }
            body_bytes[..cl].to_vec()
        } else {
            body_bytes.to_vec()
        };

        // Determine Request vs Response from start line.
        if start_line.starts_with("SIP/") {
            let mut parts = start_line.splitn(3, ' ');
            let version = parts.next().ok_or(SipError::InvalidStartLine)?;
            if version != SIP_VERSION {
                return Err(SipError::InvalidVersion);
            }
            let code_s = parts.next().ok_or(SipError::InvalidStartLine)?;
            let status_code = code_s
                .parse::<u16>()
                .map_err(|_| SipError::InvalidStatusCode)?;
            if !(100..=699).contains(&status_code) {
                return Err(SipError::InvalidStatusCode);
            }
            let reason_phrase = parts.next().unwrap_or("").trim().to_string();
            Ok(Self::Response(SipResponse {
                status_code,
                reason_phrase,
                headers,
                body,
            }))
        } else {
            let mut parts = start_line.splitn(3, ' ');
            let method_s = parts.next().ok_or(SipError::InvalidStartLine)?;
            let uri = parts.next().ok_or(SipError::InvalidStartLine)?;
            let version = parts.next().ok_or(SipError::InvalidStartLine)?.trim();
            if method_s.is_empty() || uri.is_empty() {
                return Err(SipError::InvalidStartLine);
            }
            if version != SIP_VERSION {
                return Err(SipError::InvalidVersion);
            }
            Ok(Self::Request(SipRequest {
                method: Method::parse(method_s),
                uri: uri.to_string(),
                headers,
                body,
            }))
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        match self {
            Self::Request(r) => r.to_bytes(),
            Self::Response(r) => r.to_bytes(),
        }
    }

    pub fn headers(&self) -> &Headers {
        match self {
            Self::Request(r) => &r.headers,
            Self::Response(r) => &r.headers,
        }
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn unquote(s: &str) -> &str {
    s.strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
        .unwrap_or(s)
}

fn parse_semicolon_params(s: &str) -> Vec<(String, Option<String>)> {
    let mut out = Vec::new();
    for part in s.split(';') {
        let p = part.trim();
        if p.is_empty() {
            continue;
        }
        if let Some((k, v)) = p.split_once('=') {
            out.push((k.trim().to_string(), Some(v.trim().to_string())));
        } else {
            out.push((p.to_string(), None));
        }
    }
    out
}

fn split_csv_headers(values: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    for v in values {
        for item in v.split(',') {
            let t = item.trim();
            if !t.is_empty() {
                out.push(t.to_string());
            }
        }
    }
    out
}

fn split_commas_outside_quotes_and_angles(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut in_quotes = false;
    let mut in_angles = false;
    let mut start = 0;
    for (idx, ch) in s.char_indices() {
        match ch {
            '"' => in_quotes = !in_quotes,
            '<' if !in_quotes => in_angles = true,
            '>' if !in_quotes => in_angles = false,
            ',' if !in_quotes && !in_angles => {
                let slice = s[start..idx].trim();
                if !slice.is_empty() {
                    out.push(slice);
                }
                start = idx + 1;
            }
            _ => {}
        }
    }
    let tail = s[start..].trim();
    if !tail.is_empty() {
        out.push(tail);
    }
    out
}

fn parse_name_addr_list(values: &[&str]) -> Vec<NameAddr> {
    let mut out = Vec::new();
    for v in values {
        for item in split_commas_outside_quotes_and_angles(v) {
            if let Ok(na) = NameAddr::parse(item) {
                out.push(na);
            }
        }
    }
    out
}

fn parse_security_mechanisms(values: &[&str]) -> Vec<SecurityMechanism> {
    let mut out = Vec::new();
    for v in values {
        for item in split_commas_outside_quotes_and_angles(v) {
            if let Ok(sm) = SecurityMechanism::parse(item) {
                out.push(sm);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_ims_invite_with_ims_headers() {
        let mut req = SipRequest::new(Method::Invite, "sip:+6281234567890@ims.mnc010.mcc510.3gppnetwork.org;user=phone");
        req.headers.push(
            "Via",
            Via::new("UDP", "[2001:db8::1]:5060", "z9hG4bK776asdhds").to_string(),
        );
        req.headers.push("Max-Forwards", "70");
        req.headers.push(
            "From",
            NameAddr::with_tag("sip:+628111222333@ims.mnc010.mcc510.3gppnetwork.org", "tag1234").to_string(),
        );
        req.headers.push(
            "To",
            NameAddr::new("sip:+6281234567890@ims.mnc010.mcc510.3gppnetwork.org;user=phone").to_string(),
        );
        req.headers.push("Call-ID", "a84b4c76e66710@ue");
        req.headers.push("CSeq", CSeq::new(1, Method::Invite).to_string());
        req.headers.push("Supported", "precondition, 100rel, timer");
        req.headers.push(
            "P-Preferred-Identity",
            "<sip:+628111222333@ims.mnc010.mcc510.3gppnetwork.org>",
        );
        req.headers.push(
            "P-Access-Network-Info",
            PAccessNetworkInfo::e_utran_fdd("5101000010001234").to_string(),
        );
        req.headers.push(
            "Route",
            "<sip:orig@scscf.ims.mnc010.mcc510.3gppnetwork.org:6060;lr>",
        );

        let raw = req.to_bytes();
        let parsed = SipMessage::parse(&raw).expect("parse invite");
        match parsed {
            SipMessage::Request(r) => {
                assert_eq!(r.method, Method::Invite);
                assert!(r.headers.supports("precondition"));
                assert!(r.headers.supports("100rel"));
                assert!(r.headers.supports("timer"));
                assert_eq!(r.headers.cseq().unwrap(), CSeq::new(1, Method::Invite));
                let pani = r.headers.p_access_network_info().unwrap();
                assert_eq!(pani.access_type, "3GPP-E-UTRAN-FDD");
                assert_eq!(pani.param("utran-cell-id-3gpp"), Some("5101000010001234"));
                let ppi = r.headers.p_preferred_identity().unwrap();
                assert_eq!(ppi.uri, "sip:+628111222333@ims.mnc010.mcc510.3gppnetwork.org");
            }
            _ => panic!("expected request"),
        }
    }

    #[test]
    fn parse_compact_headers_and_ims_security_headers() {
        let wire = concat!(
            "SIP/2.0 200 OK\r\n",
            "v: SIP/2.0/TCP [2001:db8::1]:5062;branch=z9hG4bKreg1\r\n",
            "f: <sip:user@ims.example>;tag=abc\r\n",
            "t: <sip:user@ims.example>;tag=def\r\n",
            "i: call-reg-1\r\n",
            "CSeq: 2 REGISTER\r\n",
            "P-Associated-URI: <sip:+628111@ims.example>, <tel:+628111>\r\n",
            "Service-Route: <sip:orig@scscf.ims.example:6060;lr>\r\n",
            "Security-Server: ipsec-3gpp; alg=hmac-sha-1-96; ealg=aes-cbc; prot=esp; mod=trans; spi-c=4096; spi-s=4097; port-c=5062; port-s=5064; q=0.5\r\n",
            "k: path, sec-agree\r\n",
            "l: 0\r\n",
            "\r\n"
        );
        let msg = SipMessage::parse(wire.as_bytes()).expect("parse 200 OK");
        let SipMessage::Response(resp) = msg else {
            panic!("expected response");
        };
        assert_eq!(resp.status_code, status::OK);
        assert_eq!(resp.headers.call_id(), Some("call-reg-1"));
        assert_eq!(resp.headers.from().unwrap().tag(), Some("abc"));
        assert_eq!(resp.headers.to().unwrap().tag(), Some("def"));
        let uris = resp.headers.p_associated_uris();
        assert_eq!(uris.len(), 2);
        assert_eq!(uris[0].uri, "sip:+628111@ims.example");
        assert_eq!(uris[1].uri, "tel:+628111");
        let routes = resp.headers.service_routes();
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].uri, "sip:orig@scscf.ims.example:6060;lr");
        let sec = resp.headers.security_server();
        assert_eq!(sec.len(), 1);
        assert_eq!(sec[0].mechanism_name, "ipsec-3gpp");
        assert_eq!(sec[0].spi_c(), Some(4096));
        assert_eq!(sec[0].port_s(), Some(5064));
        assert!(resp.headers.supports("path"));
    }

    #[test]
    fn parse_prack_update_message_subscribe_notify() {
        for (method, expected) in [
            ("REGISTER", Method::Register),
            ("INVITE", Method::Invite),
            ("PRACK", Method::Prack),
            ("UPDATE", Method::Update),
            ("ACK", Method::Ack),
            ("BYE", Method::Bye),
            ("CANCEL", Method::Cancel),
            ("MESSAGE", Method::Message),
            ("SUBSCRIBE", Method::Subscribe),
            ("NOTIFY", Method::Notify),
        ] {
            let wire = format!(
                "{method} sip:bob@ims.example SIP/2.0\r\nVia: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK1\r\nCSeq: 1 {method}\r\nContent-Length: 0\r\n\r\n"
            );
            let SipMessage::Request(req) = SipMessage::parse(wire.as_bytes()).unwrap() else {
                panic!("expected request");
            };
            assert_eq!(req.method, expected);
            assert_eq!(req.headers.cseq().unwrap().method, expected);
        }
    }
}
