// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 The Yasvara Project

//! RFC 4566 SDP Offer/Answer builder and parser for VoLTE (EVS, AMR-WB, AMR-NB,
//! telephone-event, RFC 3312 QoS preconditions) and ViLTE (H.265/HEVC, H.264/AVC).

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

/// Errors produced while parsing SDP payloads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SdpError {
    Empty,
    InvalidLine(String),
    MissingOrigin,
    InvalidMediaLine(String),
    InvalidNumber(String),
}

impl fmt::Display for SdpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => write!(f, "empty SDP payload"),
            Self::InvalidLine(l) => write!(f, "invalid SDP line: {l}"),
            Self::MissingOrigin => write!(f, "missing SDP o= origin line"),
            Self::InvalidMediaLine(l) => write!(f, "invalid SDP m= line: {l}"),
            Self::InvalidNumber(s) => write!(f, "invalid numeric value in SDP: {s}"),
        }
    }
}

/// Media stream direction attribute (`a=sendrecv` / `sendonly` / `recvonly` / `inactive`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MediaDirection {
    SendRecv,
    SendOnly,
    RecvOnly,
    Inactive,
}

impl MediaDirection {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::SendRecv => "sendrecv",
            Self::SendOnly => "sendonly",
            Self::RecvOnly => "recvonly",
            Self::Inactive => "inactive",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "sendrecv" => Some(Self::SendRecv),
            "sendonly" => Some(Self::SendOnly),
            "recvonly" => Some(Self::RecvOnly),
            "inactive" => Some(Self::Inactive),
            _ => None,
        }
    }

    /// Answer direction corresponding to a remote offer direction.
    pub fn answer_for(offer: Self) -> Self {
        match offer {
            Self::SendRecv => Self::SendRecv,
            Self::SendOnly => Self::RecvOnly,
            Self::RecvOnly => Self::SendOnly,
            Self::Inactive => Self::Inactive,
        }
    }
}

/// RFC 3312 QoS precondition strength tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QosStrength {
    Mandatory,
    Optional,
    None,
    Unknown,
}

impl QosStrength {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Mandatory => "mandatory",
            Self::Optional => "optional",
            Self::None => "none",
            Self::Unknown => "unknown",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "mandatory" => Some(Self::Mandatory),
            "optional" => Some(Self::Optional),
            "none" => Some(Self::None),
            "unknown" => Some(Self::Unknown),
            _ => None,
        }
    }
}

/// RFC 3312 QoS precondition direction tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QosDirection {
    None,
    Send,
    Recv,
    SendRecv,
}

impl QosDirection {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Send => "send",
            Self::Recv => "recv",
            Self::SendRecv => "sendrecv",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "none" => Some(Self::None),
            "send" => Some(Self::Send),
            "recv" => Some(Self::Recv),
            "sendrecv" => Some(Self::SendRecv),
            _ => None,
        }
    }

    pub fn is_met_for(&self, desired: Self) -> bool {
        match desired {
            Self::None => true,
            Self::Send => matches!(self, Self::Send | Self::SendRecv),
            Self::Recv => matches!(self, Self::Recv | Self::SendRecv),
            Self::SendRecv => matches!(self, Self::SendRecv),
        }
    }
}

/// RFC 3312 `a=curr:qos` / `a=des:qos` / `a=conf:qos` status attributes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QosPreconditions {
    pub curr_local: QosDirection,
    pub curr_remote: QosDirection,
    pub des_local_strength: QosStrength,
    pub des_local_dir: QosDirection,
    pub des_remote_strength: QosStrength,
    pub des_remote_dir: QosDirection,
    pub conf_remote: Option<QosDirection>,
}

impl Default for QosPreconditions {
    fn default() -> Self {
        Self::volte_initial()
    }
}

impl QosPreconditions {
    /// Standard 3GPP TS 24.229 initial VoLTE QoS preconditions before dedicated bearer setup.
    pub fn volte_initial() -> Self {
        Self {
            curr_local: QosDirection::None,
            curr_remote: QosDirection::None,
            des_local_strength: QosStrength::Mandatory,
            des_local_dir: QosDirection::SendRecv,
            des_remote_strength: QosStrength::Optional,
            des_remote_dir: QosDirection::SendRecv,
            conf_remote: None,
        }
    }

    /// Check whether all mandatory QoS preconditions are satisfied.
    pub fn is_satisfied(&self) -> bool {
        let local_ok = self.des_local_strength != QosStrength::Mandatory
            || self.curr_local.is_met_for(self.des_local_dir);
        let remote_ok = self.des_remote_strength != QosStrength::Mandatory
            || self.curr_remote.is_met_for(self.des_remote_dir);
        local_ok && remote_ok
    }

    /// Mark local dedicated EPS/5G QoS bearer as established (`sendrecv`).
    pub fn mark_local_met(&mut self) {
        self.curr_local = QosDirection::SendRecv;
    }

    /// Emit `a=` attribute lines for this QoS state.
    pub fn to_attributes(&self) -> Vec<(String, Option<String>)> {
        let mut attrs = vec![
            (
                "curr".to_string(),
                Some(format!("qos local {}", self.curr_local.as_str())),
            ),
            (
                "curr".to_string(),
                Some(format!("qos remote {}", self.curr_remote.as_str())),
            ),
            (
                "des".to_string(),
                Some(format!(
                    "qos {} local {}",
                    self.des_local_strength.as_str(),
                    self.des_local_dir.as_str()
                )),
            ),
            (
                "des".to_string(),
                Some(format!(
                    "qos {} remote {}",
                    self.des_remote_strength.as_str(),
                    self.des_remote_dir.as_str()
                )),
            ),
        ];
        if let Some(conf) = self.conf_remote {
            attrs.push((
                "conf".to_string(),
                Some(format!("qos remote {}", conf.as_str())),
            ));
        }
        attrs
    }
}

/// RTP payload mapping (`a=rtpmap` + optional `a=fmtp`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RtpCodec {
    pub payload_type: u8,
    pub encoding_name: String,
    pub clock_rate: u32,
    pub channels: Option<u8>,
    pub fmtp: Option<String>,
}

impl RtpCodec {
    pub fn evs(payload_type: u8) -> Self {
        Self {
            payload_type,
            encoding_name: "EVS".into(),
            clock_rate: 16000,
            channels: Some(1),
            fmtp: Some("br=5.9-24.4; bw=nb-swb; max-red=0; ch-aw-recv=2".into()),
        }
    }

    pub fn amr_wb(payload_type: u8, octet_align: bool) -> Self {
        Self {
            payload_type,
            encoding_name: "AMR-WB".into(),
            clock_rate: 16000,
            channels: Some(1),
            fmtp: Some(format!(
                "mode-change-capability=2; max-red=0; octet-align={}",
                u8::from(octet_align)
            )),
        }
    }

    pub fn amr_nb(payload_type: u8, octet_align: bool) -> Self {
        Self {
            payload_type,
            encoding_name: "AMR".into(),
            clock_rate: 8000,
            channels: Some(1),
            fmtp: Some(format!(
                "mode-change-capability=2; max-red=0; octet-align={}",
                u8::from(octet_align)
            )),
        }
    }

    pub fn telephone_event(payload_type: u8, clock_rate: u32) -> Self {
        Self {
            payload_type,
            encoding_name: "telephone-event".into(),
            clock_rate,
            channels: None,
            fmtp: Some("0-15".into()),
        }
    }

    pub fn h265(payload_type: u8) -> Self {
        Self {
            payload_type,
            encoding_name: "H265".into(),
            clock_rate: 90000,
            channels: None,
            fmtp: Some("profile-id=1; level-id=93".into()),
        }
    }

    pub fn h264(payload_type: u8) -> Self {
        Self {
            payload_type,
            encoding_name: "H264".into(),
            clock_rate: 90000,
            channels: None,
            fmtp: Some("packetization-mode=1; profile-level-id=42e01f".into()),
        }
    }

    pub fn rtpmap_value(&self) -> String {
        match self.channels {
            Some(ch) => format!("{} {}/{}/{}", self.payload_type, self.encoding_name, self.clock_rate, ch),
            None => format!("{} {}/{}", self.payload_type, self.encoding_name, self.clock_rate),
        }
    }
}

/// SDP `o=` origin line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Origin {
    pub username: String,
    pub session_id: u64,
    pub session_version: u64,
    pub nettype: String,
    pub addrtype: String,
    pub unicast_address: String,
}

/// SDP `c=` connection data line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Connection {
    pub nettype: String,
    pub addrtype: String,
    pub address: String,
}

impl Connection {
    pub fn ipv4(addr: impl Into<String>) -> Self {
        Self {
            nettype: "IN".into(),
            addrtype: "IP4".into(),
            address: addr.into(),
        }
    }

    pub fn ipv6(addr: impl Into<String>) -> Self {
        Self {
            nettype: "IN".into(),
            addrtype: "IP6".into(),
            address: addr.into(),
        }
    }

    pub fn from_ip(ip: &str) -> Self {
        if ip.contains(':') {
            Self::ipv6(ip)
        } else {
            Self::ipv4(ip)
        }
    }
}

/// SDP `m=` media section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MediaDescription {
    pub media: String,
    pub port: u16,
    pub proto: String,
    pub formats: Vec<u8>,
    pub connection: Option<Connection>,
    pub bandwidths: Vec<(String, u32)>,
    pub codecs: Vec<RtpCodec>,
    pub direction: MediaDirection,
    pub ptime: Option<u32>,
    pub maxptime: Option<u32>,
    pub preconditions: Option<QosPreconditions>,
    pub extra_attributes: Vec<(String, Option<String>)>,
}

impl MediaDescription {
    pub fn is_audio(&self) -> bool {
        self.media.eq_ignore_ascii_case("audio")
    }

    pub fn is_video(&self) -> bool {
        self.media.eq_ignore_ascii_case("video")
    }

    pub fn find_codec(&self, encoding_name: &str) -> Option<&RtpCodec> {
        self.codecs
            .iter()
            .find(|c| c.encoding_name.eq_ignore_ascii_case(encoding_name))
    }
}

/// Full RFC 4566 SDP session description.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SdpSession {
    pub version: u8,
    pub origin: Origin,
    pub session_name: String,
    pub connection: Option<Connection>,
    pub bandwidths: Vec<(String, u32)>,
    pub timing: (u64, u64),
    pub attributes: Vec<(String, Option<String>)>,
    pub media: Vec<MediaDescription>,
}

impl SdpSession {
    /// Build a 3GPP VoLTE audio SDP offer (EVS, AMR-WB, AMR-NB, telephone-event + QoS preconditions).
    pub fn build_volte_offer(local_ip: &str, audio_port: u16, session_id: u64) -> Self {
        let conn = Connection::from_ip(local_ip);
        let codecs = vec![
            RtpCodec::evs(107),
            RtpCodec::amr_wb(104, true),
            RtpCodec::amr_wb(102, false),
            RtpCodec::amr_nb(97, true),
            RtpCodec::telephone_event(101, 16000),
            RtpCodec::telephone_event(99, 8000),
        ];
        let formats = codecs.iter().map(|c| c.payload_type).collect();
        let audio = MediaDescription {
            media: "audio".into(),
            port: audio_port,
            proto: "RTP/AVP".into(),
            formats,
            connection: None,
            bandwidths: vec![("AS".into(), 49), ("RS".into(), 0), ("RR".into(), 2000)],
            codecs,
            direction: MediaDirection::SendRecv,
            ptime: Some(20),
            maxptime: Some(240),
            preconditions: Some(QosPreconditions::volte_initial()),
            extra_attributes: Vec::new(),
        };

        Self {
            version: 0,
            origin: Origin {
                username: "-".into(),
                session_id,
                session_version: session_id,
                nettype: "IN".into(),
                addrtype: conn.addrtype.clone(),
                unicast_address: conn.address.clone(),
            },
            session_name: "Yasvara-IMS".into(),
            connection: Some(conn),
            bandwidths: Vec::new(),
            timing: (0, 0),
            attributes: Vec::new(),
            media: vec![audio],
        }
    }

    /// Build a 3GPP ViLTE audio + video SDP offer (VoLTE audio + H.265/HEVC & H.264/AVC video).
    pub fn build_vilte_offer(
        local_ip: &str,
        audio_port: u16,
        video_port: u16,
        session_id: u64,
    ) -> Self {
        let mut sdp = Self::build_volte_offer(local_ip, audio_port, session_id);
        let video_codecs = vec![RtpCodec::h265(120), RtpCodec::h264(119)];
        let formats = video_codecs.iter().map(|c| c.payload_type).collect();
        let video = MediaDescription {
            media: "video".into(),
            port: video_port,
            proto: "RTP/AVPF".into(),
            formats,
            connection: None,
            bandwidths: vec![("AS".into(), 512), ("RS".into(), 0), ("RR".into(), 2500)],
            codecs: video_codecs,
            direction: MediaDirection::SendRecv,
            ptime: None,
            maxptime: None,
            preconditions: Some(QosPreconditions::volte_initial()),
            extra_attributes: vec![
                ("rtcp-fb".into(), Some("* nack pli".into())),
                ("rtcp-fb".into(), Some("* ccm fir".into())),
            ],
        };
        sdp.media.push(video);
        sdp
    }

    /// Check whether all media sections with QoS preconditions have satisfied them.
    pub fn are_preconditions_met(&self) -> bool {
        self.media
            .iter()
            .filter(|m| m.port > 0)
            .all(|m| m.preconditions.as_ref().map_or(true, |q| q.is_satisfied()))
    }

    /// Mark local QoS preconditions as met on all active media sections and bump `o=` version.
    pub fn mark_local_qos_met(&mut self) {
        self.origin.session_version += 1;
        for m in &mut self.media {
            if m.port > 0 {
                if let Some(ref mut qos) = m.preconditions {
                    qos.mark_local_met();
                }
            }
        }
    }

    /// Parse an RFC 4566 SDP payload from text.
    pub fn parse(input: &str) -> Result<Self, SdpError> {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return Err(SdpError::Empty);
        }

        let mut version: u8 = 0;
        let mut origin: Option<Origin> = None;
        let mut session_name = String::from("-");
        let mut connection: Option<Connection> = None;
        let mut bandwidths: Vec<(String, u32)> = Vec::new();
        let mut timing: (u64, u64) = (0, 0);
        let mut attributes: Vec<(String, Option<String>)> = Vec::new();
        let mut media: Vec<MediaDescription> = Vec::new();

        for raw_line in trimmed.lines() {
            let line = raw_line.trim_end_matches('\r');
            if line.is_empty() {
                continue;
            }
            if line.len() < 2 || line.as_bytes()[1] != b'=' {
                return Err(SdpError::InvalidLine(line.to_string()));
            }
            let key = line.as_bytes()[0] as char;
            let val = &line[2..];

            match key {
                'v' => {
                    version = val
                        .trim()
                        .parse::<u8>()
                        .map_err(|_| SdpError::InvalidNumber(val.to_string()))?;
                }
                'o' => {
                    let parts: Vec<&str> = val.split_whitespace().collect();
                    if parts.len() < 6 {
                        return Err(SdpError::InvalidLine(line.to_string()));
                    }
                    origin = Some(Origin {
                        username: parts[0].to_string(),
                        session_id: parts[1]
                            .parse::<u64>()
                            .map_err(|_| SdpError::InvalidNumber(parts[1].to_string()))?,
                        session_version: parts[2]
                            .parse::<u64>()
                            .map_err(|_| SdpError::InvalidNumber(parts[2].to_string()))?,
                        nettype: parts[3].to_string(),
                        addrtype: parts[4].to_string(),
                        unicast_address: parts[5].to_string(),
                    });
                }
                's' => {
                    session_name = val.to_string();
                }
                'c' => {
                    let parts: Vec<&str> = val.split_whitespace().collect();
                    if parts.len() < 3 {
                        return Err(SdpError::InvalidLine(line.to_string()));
                    }
                    let conn = Connection {
                        nettype: parts[0].to_string(),
                        addrtype: parts[1].to_string(),
                        address: parts[2].to_string(),
                    };
                    if let Some(m) = media.last_mut() {
                        m.connection = Some(conn);
                    } else {
                        connection = Some(conn);
                    }
                }
                'b' => {
                    if let Some((bw_type, bw_val)) = val.split_once(':') {
                        let v = bw_val
                            .trim()
                            .parse::<u32>()
                            .map_err(|_| SdpError::InvalidNumber(bw_val.to_string()))?;
                        if let Some(m) = media.last_mut() {
                            m.bandwidths.push((bw_type.trim().to_string(), v));
                        } else {
                            bandwidths.push((bw_type.trim().to_string(), v));
                        }
                    }
                }
                't' => {
                    let parts: Vec<&str> = val.split_whitespace().collect();
                    if parts.len() >= 2 {
                        let start = parts[0]
                            .parse::<u64>()
                            .map_err(|_| SdpError::InvalidNumber(parts[0].to_string()))?;
                        let stop = parts[1]
                            .parse::<u64>()
                            .map_err(|_| SdpError::InvalidNumber(parts[1].to_string()))?;
                        timing = (start, stop);
                    }
                }
                'm' => {
                    let parts: Vec<&str> = val.split_whitespace().collect();
                    if parts.len() < 4 {
                        return Err(SdpError::InvalidMediaLine(line.to_string()));
                    }
                    let port_str = parts[1].split('/').next().unwrap_or(parts[1]);
                    let port = port_str
                        .parse::<u16>()
                        .map_err(|_| SdpError::InvalidNumber(port_str.to_string()))?;
                    let mut formats = Vec::new();
                    for fmt_s in &parts[3..] {
                        if let Ok(pt) = fmt_s.parse::<u8>() {
                            formats.push(pt);
                        }
                    }
                    media.push(MediaDescription {
                        media: parts[0].to_string(),
                        port,
                        proto: parts[2].to_string(),
                        formats,
                        connection: None,
                        bandwidths: Vec::new(),
                        codecs: Vec::new(),
                        direction: MediaDirection::SendRecv,
                        ptime: None,
                        maxptime: None,
                        preconditions: None,
                        extra_attributes: Vec::new(),
                    });
                }
                'a' => {
                    let (attr_name, attr_val) = match val.split_once(':') {
                        Some((k, v)) => (k.trim(), Some(v.trim())),
                        None => (val.trim(), None),
                    };
                    if let Some(m) = media.last_mut() {
                        apply_media_attribute(m, attr_name, attr_val);
                    } else {
                        attributes.push((attr_name.to_string(), attr_val.map(|s| s.to_string())));
                    }
                }
                _ => {
                    // Ignore optional lines like i=, u=, e=, p=, r=, z=, k=.
                }
            }
        }

        let origin = origin.ok_or(SdpError::MissingOrigin)?;
        Ok(Self {
            version,
            origin,
            session_name,
            connection,
            bandwidths,
            timing,
            attributes,
            media,
        })
    }

    /// Serialize this SDP session into RFC 4566 CRLF-delimited text.
    pub fn serialize(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!("v={}\r\n", self.version));
        out.push_str(&format!(
            "o={} {} {} {} {} {}\r\n",
            self.origin.username,
            self.origin.session_id,
            self.origin.session_version,
            self.origin.nettype,
            self.origin.addrtype,
            self.origin.unicast_address
        ));
        out.push_str(&format!("s={}\r\n", self.session_name));
        if let Some(ref c) = self.connection {
            out.push_str(&format!("c={} {} {}\r\n", c.nettype, c.addrtype, c.address));
        }
        for (bw_t, bw_v) in &self.bandwidths {
            out.push_str(&format!("b={bw_t}:{bw_v}\r\n"));
        }
        out.push_str(&format!("t={} {}\r\n", self.timing.0, self.timing.1));
        for (k, v) in &self.attributes {
            match v {
                Some(val) => out.push_str(&format!("a={k}:{val}\r\n")),
                None => out.push_str(&format!("a={k}\r\n")),
            }
        }

        for m in &self.media {
            out.push_str(&format!("m={} {} {}", m.media, m.port, m.proto));
            for pt in &m.formats {
                out.push_str(&format!(" {pt}"));
            }
            out.push_str("\r\n");

            if let Some(ref c) = m.connection {
                out.push_str(&format!("c={} {} {}\r\n", c.nettype, c.addrtype, c.address));
            }
            for (bw_t, bw_v) in &m.bandwidths {
                out.push_str(&format!("b={bw_t}:{bw_v}\r\n"));
            }
            for codec in &m.codecs {
                out.push_str(&format!("a=rtpmap:{}\r\n", codec.rtpmap_value()));
                if let Some(ref fmtp) = codec.fmtp {
                    out.push_str(&format!("a=fmtp:{} {fmtp}\r\n", codec.payload_type));
                }
            }
            if let Some(ptime) = m.ptime {
                out.push_str(&format!("a=ptime:{ptime}\r\n"));
            }
            if let Some(maxptime) = m.maxptime {
                out.push_str(&format!("a=maxptime:{maxptime}\r\n"));
            }
            if let Some(ref qos) = m.preconditions {
                for (k, v) in qos.to_attributes() {
                    if let Some(val) = v {
                        out.push_str(&format!("a={k}:{val}\r\n"));
                    }
                }
            }
            out.push_str(&format!("a={}\r\n", m.direction.as_str()));
            for (k, v) in &m.extra_attributes {
                match v {
                    Some(val) => out.push_str(&format!("a={k}:{val}\r\n")),
                    None => out.push_str(&format!("a={k}\r\n")),
                }
            }
        }

        out
    }
}

fn apply_media_attribute(m: &mut MediaDescription, name: &str, val: Option<&str>) {
    if val.is_none() {
        if let Some(dir) = MediaDirection::parse(name) {
            m.direction = dir;
            return;
        }
    }

    match (name, val) {
        ("rtpmap", Some(v)) => {
            if let Some((pt_s, enc_part)) = v.split_once(' ') {
                if let Ok(pt) = pt_s.trim().parse::<u8>() {
                    let mut segs = enc_part.trim().split('/');
                    if let (Some(enc), Some(rate_s)) = (segs.next(), segs.next()) {
                        if let Ok(rate) = rate_s.parse::<u32>() {
                            let channels = segs.next().and_then(|c| c.parse::<u8>().ok());
                            if let Some(existing) =
                                m.codecs.iter_mut().find(|c| c.payload_type == pt)
                            {
                                existing.encoding_name = enc.to_string();
                                existing.clock_rate = rate;
                                existing.channels = channels;
                            } else {
                                m.codecs.push(RtpCodec {
                                    payload_type: pt,
                                    encoding_name: enc.to_string(),
                                    clock_rate: rate,
                                    channels,
                                    fmtp: None,
                                });
                            }
                            return;
                        }
                    }
                }
            }
            m.extra_attributes
                .push((name.to_string(), Some(v.to_string())));
        }
        ("fmtp", Some(v)) => {
            if let Some((pt_s, params)) = v.split_once(' ') {
                if let Ok(pt) = pt_s.trim().parse::<u8>() {
                    if let Some(existing) = m.codecs.iter_mut().find(|c| c.payload_type == pt) {
                        existing.fmtp = Some(params.trim().to_string());
                    } else {
                        m.codecs.push(RtpCodec {
                            payload_type: pt,
                            encoding_name: String::new(),
                            clock_rate: 0,
                            channels: None,
                            fmtp: Some(params.trim().to_string()),
                        });
                    }
                    return;
                }
            }
            m.extra_attributes
                .push((name.to_string(), Some(v.to_string())));
        }
        ("ptime", Some(v)) => {
            if let Ok(p) = v.parse::<u32>() {
                m.ptime = Some(p);
            }
        }
        ("maxptime", Some(v)) => {
            if let Ok(p) = v.parse::<u32>() {
                m.maxptime = Some(p);
            }
        }
        ("curr", Some(v)) => {
            let parts: Vec<&str> = v.split_whitespace().collect();
            if parts.len() == 3 && parts[0] == "qos" {
                if let Some(dir) = QosDirection::parse(parts[2]) {
                    let qos = m
                        .preconditions
                        .get_or_insert_with(QosPreconditions::volte_initial);
                    match parts[1] {
                        "local" => qos.curr_local = dir,
                        "remote" => qos.curr_remote = dir,
                        _ => {}
                    }
                    return;
                }
            }
            m.extra_attributes
                .push((name.to_string(), Some(v.to_string())));
        }
        ("des", Some(v)) => {
            let parts: Vec<&str> = v.split_whitespace().collect();
            if parts.len() == 4 && parts[0] == "qos" {
                if let (Some(strength), Some(dir)) =
                    (QosStrength::parse(parts[1]), QosDirection::parse(parts[3]))
                {
                    let qos = m
                        .preconditions
                        .get_or_insert_with(QosPreconditions::volte_initial);
                    match parts[2] {
                        "local" => {
                            qos.des_local_strength = strength;
                            qos.des_local_dir = dir;
                        }
                        "remote" => {
                            qos.des_remote_strength = strength;
                            qos.des_remote_dir = dir;
                        }
                        _ => {}
                    }
                    return;
                }
            }
            m.extra_attributes
                .push((name.to_string(), Some(v.to_string())));
        }
        ("conf", Some(v)) => {
            let parts: Vec<&str> = v.split_whitespace().collect();
            if parts.len() == 3 && parts[0] == "qos" && parts[1] == "remote" {
                if let Some(dir) = QosDirection::parse(parts[2]) {
                    let qos = m
                        .preconditions
                        .get_or_insert_with(QosPreconditions::volte_initial);
                    qos.conf_remote = Some(dir);
                    return;
                }
            }
            m.extra_attributes
                .push((name.to_string(), Some(v.to_string())));
        }
        _ => {
            m.extra_attributes
                .push((name.to_string(), val.map(|s| s.to_string())));
        }
    }
}

/// Local UE media capabilities used when negotiating an SDP Answer for an incoming offer.
#[derive(Debug, Clone)]
pub struct LocalMediaCaps {
    pub local_ip: String,
    pub audio_port: u16,
    pub video_port: Option<u16>,
    pub local_qos_met: bool,
    pub session_id: u64,
}

/// Result of RFC 3264 Offer/Answer negotiation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NegotiationResult {
    pub answer: SdpSession,
    pub selected_audio_codec: Option<RtpCodec>,
    pub selected_video_codec: Option<RtpCodec>,
}

/// Negotiate a 3GPP VoLTE/ViLTE SDP Answer against a remote SDP Offer.
///
/// Audio preference order: `EVS` > `AMR-WB` > `AMR`.
/// Video preference order: `H265` > `H264` (rejected with port 0 if `video_port` is `None`).
pub fn negotiate_answer(offer: &SdpSession, caps: &LocalMediaCaps) -> NegotiationResult {
    let conn = Connection::from_ip(&caps.local_ip);
    let mut answer_media = Vec::new();
    let mut selected_audio_codec = None;
    let mut selected_video_codec = None;

    for m in &offer.media {
        if m.is_audio() && m.port > 0 {
            let chosen = ["EVS", "AMR-WB", "AMR"]
                .iter()
                .find_map(|name| m.find_codec(name).cloned());

            if let Some(codec) = chosen {
                let mut codecs = vec![codec.clone()];
                // Include matching telephone-event if offered at the same clock rate.
                if let Some(te) = m.codecs.iter().find(|c| {
                    c.encoding_name.eq_ignore_ascii_case("telephone-event")
                        && c.clock_rate == codec.clock_rate
                }) {
                    codecs.push(te.clone());
                }
                let formats = codecs.iter().map(|c| c.payload_type).collect();
                let qos = m.preconditions.as_ref().map(|remote_qos| {
                    QosPreconditions {
                        curr_local: if caps.local_qos_met {
                            QosDirection::SendRecv
                        } else {
                            QosDirection::None
                        },
                        // From answerer's perspective, remote's local is our remote.
                        curr_remote: remote_qos.curr_local,
                        des_local_strength: QosStrength::Mandatory,
                        des_local_dir: QosDirection::SendRecv,
                        des_remote_strength: remote_qos.des_local_strength,
                        des_remote_dir: remote_qos.des_local_dir,
                        conf_remote: if !remote_qos.curr_local.is_met_for(QosDirection::SendRecv) {
                            Some(QosDirection::SendRecv)
                        } else {
                            None
                        },
                    }
                });
                selected_audio_codec = Some(codec);
                answer_media.push(MediaDescription {
                    media: "audio".into(),
                    port: caps.audio_port,
                    proto: m.proto.clone(),
                    formats,
                    connection: None,
                    bandwidths: vec![("AS".into(), 49)],
                    codecs,
                    direction: MediaDirection::answer_for(m.direction),
                    ptime: m.ptime.or(Some(20)),
                    maxptime: m.maxptime.or(Some(240)),
                    preconditions: qos,
                    extra_attributes: Vec::new(),
                });
            } else {
                answer_media.push(rejected_media(m));
            }
        } else if m.is_video() && m.port > 0 {
            if let Some(vport) = caps.video_port {
                let chosen = ["H265", "H264"]
                    .iter()
                    .find_map(|name| m.find_codec(name).cloned());
                if let Some(codec) = chosen {
                    let formats = vec![codec.payload_type];
                    let qos = m.preconditions.as_ref().map(|remote_qos| QosPreconditions {
                        curr_local: if caps.local_qos_met {
                            QosDirection::SendRecv
                        } else {
                            QosDirection::None
                        },
                        curr_remote: remote_qos.curr_local,
                        des_local_strength: QosStrength::Mandatory,
                        des_local_dir: QosDirection::SendRecv,
                        des_remote_strength: remote_qos.des_local_strength,
                        des_remote_dir: remote_qos.des_local_dir,
                        conf_remote: None,
                    });
                    selected_video_codec = Some(codec.clone());
                    answer_media.push(MediaDescription {
                        media: "video".into(),
                        port: vport,
                        proto: m.proto.clone(),
                        formats,
                        connection: None,
                        bandwidths: vec![("AS".into(), 512)],
                        codecs: vec![codec],
                        direction: MediaDirection::answer_for(m.direction),
                        ptime: None,
                        maxptime: None,
                        preconditions: qos,
                        extra_attributes: Vec::new(),
                    });
                } else {
                    answer_media.push(rejected_media(m));
                }
            } else {
                answer_media.push(rejected_media(m));
            }
        } else {
            answer_media.push(rejected_media(m));
        }
    }

    let answer = SdpSession {
        version: 0,
        origin: Origin {
            username: "-".into(),
            session_id: caps.session_id,
            session_version: caps.session_id,
            nettype: "IN".into(),
            addrtype: conn.addrtype.clone(),
            unicast_address: conn.address.clone(),
        },
        session_name: "Yasvara-IMS".into(),
        connection: Some(conn),
        bandwidths: Vec::new(),
        timing: (0, 0),
        attributes: Vec::new(),
        media: answer_media,
    };

    NegotiationResult {
        answer,
        selected_audio_codec,
        selected_video_codec,
    }
}

fn rejected_media(m: &MediaDescription) -> MediaDescription {
    MediaDescription {
        media: m.media.clone(),
        port: 0,
        proto: m.proto.clone(),
        formats: m.formats.first().copied().into_iter().collect(),
        connection: None,
        bandwidths: Vec::new(),
        codecs: Vec::new(),
        direction: MediaDirection::Inactive,
        ptime: None,
        maxptime: None,
        preconditions: None,
        extra_attributes: Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_vilte_sdp_with_preconditions() {
        let offer = SdpSession::build_vilte_offer("2001:db8::10", 49170, 49172, 123456);
        let text = offer.serialize();
        assert!(text.contains("a=rtpmap:107 EVS/16000/1"));
        assert!(text.contains("a=rtpmap:104 AMR-WB/16000/1"));
        assert!(text.contains("a=rtpmap:97 AMR/8000/1"));
        assert!(text.contains("a=rtpmap:120 H265/90000"));
        assert!(text.contains("a=rtpmap:119 H264/90000"));
        assert!(text.contains("a=curr:qos local none"));
        assert!(text.contains("a=des:qos mandatory local sendrecv"));
        assert!(text.contains("a=sendrecv"));

        let parsed = SdpSession::parse(&text).expect("parse vilte sdp");
        assert_eq!(parsed.media.len(), 2);
        assert!(!parsed.are_preconditions_met());
        assert_eq!(parsed.media[0].find_codec("EVS").unwrap().payload_type, 107);
        assert_eq!(parsed.media[1].find_codec("H265").unwrap().payload_type, 120);
    }

    #[test]
    fn negotiate_vilte_selects_evs_and_h265() {
        let mut offer = SdpSession::build_vilte_offer("2001:db8::10", 49170, 49172, 1);
        offer.mark_local_qos_met();
        let caps = LocalMediaCaps {
            local_ip: "2001:db8::20".into(),
            audio_port: 50000,
            video_port: Some(50002),
            local_qos_met: true,
            session_id: 2,
        };
        let res = negotiate_answer(&offer, &caps);
        assert_eq!(res.selected_audio_codec.as_ref().unwrap().encoding_name, "EVS");
        assert_eq!(res.selected_video_codec.as_ref().unwrap().encoding_name, "H265");
        assert!(res.answer.are_preconditions_met());
    }

    #[test]
    fn negotiate_volte_only_rejects_video_port_zero() {
        let offer = SdpSession::build_vilte_offer("10.0.0.1", 49170, 49172, 10);
        let caps = LocalMediaCaps {
            local_ip: "10.0.0.2".into(),
            audio_port: 50000,
            video_port: None,
            local_qos_met: false,
            session_id: 20,
        };
        let res = negotiate_answer(&offer, &caps);
        assert_eq!(res.answer.media[0].port, 50000);
        assert_eq!(res.answer.media[1].port, 0);
        assert!(res.selected_video_codec.is_none());
    }
}
