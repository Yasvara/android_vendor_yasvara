//! RFC 3550 RTCP (SR, RR, SDES, BYE) and RFC 4585 AVPF Feedback (NACK, PLI for ViLTE).

use std::fmt;

/// RTCP protocol version (always 2 per RFC 3550).
pub const RTCP_VERSION: u8 = 2;
/// RTCP Sender Report payload type (RFC 3550 Section 6.4.1).
pub const RTCP_PT_SR: u8 = 200;
/// RTCP Receiver Report payload type (RFC 3550 Section 6.4.2).
pub const RTCP_PT_RR: u8 = 201;
/// RTCP Source Description payload type (RFC 3550 Section 6.5).
pub const RTCP_PT_SDES: u8 = 202;
/// RTCP Goodbye payload type (RFC 3550 Section 6.6).
pub const RTCP_PT_BYE: u8 = 203;
/// RTCP Transport-layer Feedback payload type (RFC 4585 Section 6.2).
pub const RTCP_PT_RTPFB: u8 = 205;
/// RTCP Payload-specific Feedback payload type (RFC 4585 Section 6.3).
pub const RTCP_PT_PSFB: u8 = 206;

/// RFC 4585 Generic NACK format value (`FMT = 1` under `PT = 205`).
pub const RTCP_FMT_NACK: u8 = 1;
/// RFC 4585 Picture Loss Indication format value (`FMT = 1` under `PT = 206`).
pub const RTCP_FMT_PLI: u8 = 1;

/// Errors returned while parsing or serializing RTCP packets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RtcpError {
    /// Buffer ended before the declared RTCP packet length.
    Truncated {
        /// Expected minimum length in bytes.
        expected: usize,
        /// Actual bytes remaining.
        actual: usize,
    },
    /// RTCP version field is not 2.
    UnsupportedVersion(u8),
    /// Unknown or unsupported RTCP payload type / feedback message type.
    UnsupportedPacketType {
        /// RTCP payload type.
        pt: u8,
        /// 5-bit count / FMT field.
        fmt: u8,
    },
    /// Malformed packet layout or invalid field count.
    Malformed(&'static str),
    /// Invalid UTF-8 string in SDES or BYE reason.
    InvalidUtf8,
}

impl fmt::Display for RtcpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated { expected, actual } => {
                write!(f, "RTCP packet truncated: expected {expected} bytes, got {actual}")
            }
            Self::UnsupportedVersion(v) => write!(f, "unsupported RTCP version: {v}"),
            Self::UnsupportedPacketType { pt, fmt: fmt_val } => {
                write!(f, "unsupported RTCP packet type pt={pt} fmt={fmt_val}")
            }
            Self::Malformed(msg) => write!(f, "malformed RTCP packet: {msg}"),
            Self::InvalidUtf8 => write!(f, "invalid UTF-8 in RTCP text field"),
        }
    }
}

impl std::error::Error for RtcpError {}

/// 24-byte RFC 3550 Reception Report block carried in SR and RR packets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceptionReport {
    /// SSRC of the source to which this report pertains.
    pub ssrc: u32,
    /// Fraction of RTP packets lost since the previous SR/RR (`0..=255` = `fraction * 256`).
    pub fraction_lost: u8,
    /// Cumulative number of packets lost (24-bit signed, range `-8388608..=8388607`).
    pub cumulative_lost: i32,
    /// Extended highest sequence number received.
    pub highest_seq: u32,
    /// Interarrival jitter estimate in RTP timestamp units.
    pub jitter: u32,
    /// Middle 32 bits of the NTP timestamp from the most recent SR received.
    pub last_sr: u32,
    /// Delay since last SR in units of 1/65536 seconds.
    pub delay_since_last_sr: u32,
}

impl ReceptionReport {
    const ENCODED_LEN: usize = 24;

    fn parse(buf: &[u8]) -> Result<Self, RtcpError> {
        if buf.len() < Self::ENCODED_LEN {
            return Err(RtcpError::Truncated {
                expected: Self::ENCODED_LEN,
                actual: buf.len(),
            });
        }
        let ssrc = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
        let fraction_lost = buf[4];
        // Sign-extend 24-bit two's complement integer
        let raw_lost = (u32::from(buf[5]) << 16) | (u32::from(buf[6]) << 8) | u32::from(buf[7]);
        let cumulative_lost = if (raw_lost & 0x0080_0000) != 0 {
            (raw_lost | 0xFF00_0000) as i32
        } else {
            raw_lost as i32
        };
        let highest_seq = u32::from_be_bytes([buf[8], buf[9], buf[10], buf[11]]);
        let jitter = u32::from_be_bytes([buf[12], buf[13], buf[14], buf[15]]);
        let last_sr = u32::from_be_bytes([buf[16], buf[17], buf[18], buf[19]]);
        let delay_since_last_sr = u32::from_be_bytes([buf[20], buf[21], buf[22], buf[23]]);

        Ok(Self {
            ssrc,
            fraction_lost,
            cumulative_lost,
            highest_seq,
            jitter,
            last_sr,
            delay_since_last_sr,
        })
    }

    fn serialize_into(&self, out: &mut Vec<u8>) {
        let clamped = self.cumulative_lost.clamp(-(1 << 23), (1 << 23) - 1) as u32;
        out.extend_from_slice(&self.ssrc.to_be_bytes());
        out.push(self.fraction_lost);
        out.push(((clamped >> 16) & 0xFF) as u8);
        out.push(((clamped >> 8) & 0xFF) as u8);
        out.push((clamped & 0xFF) as u8);
        out.extend_from_slice(&self.highest_seq.to_be_bytes());
        out.extend_from_slice(&self.jitter.to_be_bytes());
        out.extend_from_slice(&self.last_sr.to_be_bytes());
        out.extend_from_slice(&self.delay_since_last_sr.to_be_bytes());
    }
}

/// RFC 3550 Sender Report (`PT = 200`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SenderReport {
    /// SSRC of the sender.
    pub ssrc: u32,
    /// NTP timestamp seconds (MSW).
    pub ntp_sec: u32,
    /// NTP timestamp fractional seconds (LSW).
    pub ntp_frac: u32,
    /// RTP timestamp corresponding to the NTP timestamp.
    pub rtp_timestamp: u32,
    /// Total RTP packets transmitted by sender.
    pub packet_count: u32,
    /// Total payload octets transmitted by sender.
    pub octet_count: u32,
    /// Reception report blocks (0..=31).
    pub reports: Vec<ReceptionReport>,
}

/// RFC 3550 Receiver Report (`PT = 201`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiverReport {
    /// SSRC of the packet sender.
    pub ssrc: u32,
    /// Reception report blocks (0..=31).
    pub reports: Vec<ReceptionReport>,
}

/// RFC 3550 Section 6.5 SDES item type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum SdesItemType {
    /// Canonical end-point identifier (CNAME = 1).
    Cname = 1,
    /// User name (NAME = 2).
    Name = 2,
    /// Electronic mail address (EMAIL = 3).
    Email = 3,
    /// Phone number (PHONE = 4).
    Phone = 4,
    /// Geographic user location (LOC = 5).
    Loc = 5,
    /// Application or tool name (TOOL = 6).
    Tool = 6,
    /// Notice / status (NOTE = 7).
    Note = 7,
    /// Private extension (PRIV = 8).
    Priv = 8,
}

impl SdesItemType {
    fn from_u8(v: u8) -> Result<Self, RtcpError> {
        match v {
            1 => Ok(Self::Cname),
            2 => Ok(Self::Name),
            3 => Ok(Self::Email),
            4 => Ok(Self::Phone),
            5 => Ok(Self::Loc),
            6 => Ok(Self::Tool),
            7 => Ok(Self::Note),
            8 => Ok(Self::Priv),
            _ => Err(RtcpError::Malformed("unknown SDES item type")),
        }
    }
}

/// A single SDES item (`type`, `value`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SdesItem {
    /// SDES item type.
    pub item_type: SdesItemType,
    /// UTF-8 text value (max 255 bytes).
    pub text: String,
}

/// One source chunk inside an SDES packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SdesChunk {
    /// SSRC/CSRC identifier.
    pub ssrc: u32,
    /// List of SDES items describing this source.
    pub items: Vec<SdesItem>,
}

/// RFC 3550 Source Description packet (`PT = 202`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SdesPacket {
    /// SDES chunks (0..=31).
    pub chunks: Vec<SdesChunk>,
}

/// RFC 3550 Goodbye packet (`PT = 203`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ByePacket {
    /// Leaving SSRC/CSRC identifiers (0..=31).
    pub ssrcs: Vec<u32>,
    /// Optional human-readable reason for leaving (max 255 bytes).
    pub reason: Option<String>,
}

/// Single 32-bit FCI entry for RFC 4585 Generic NACK (`PID` + 16-bit `BLP` bitmask).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NackEntry {
    /// Packet ID of the first lost RTP packet.
    pub pid: u16,
    /// Bitmask of following 16 lost packets (bit `i` set means `pid.wrapping_add(i + 1)` is lost).
    pub blp: u16,
}

/// RFC 4585 Section 6.2.1 Generic NACK (`PT = 205, FMT = 1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NackPacket {
    /// SSRC of packet sender.
    pub sender_ssrc: u32,
    /// SSRC of media source whose packets were lost.
    pub media_ssrc: u32,
    /// Feedback Control Information entries.
    pub entries: Vec<NackEntry>,
}

impl NackPacket {
    /// Builds a compact RFC 4585 NACK packet from a slice of lost 16-bit sequence numbers.
    pub fn from_lost_seqs(sender_ssrc: u32, media_ssrc: u32, lost_seqs: &[u16]) -> Self {
        let mut sorted = lost_seqs.to_vec();
        sorted.sort_unstable();
        sorted.dedup();

        let mut entries = Vec::new();
        let mut i = 0;
        while i < sorted.len() {
            let pid = sorted[i];
            let mut blp = 0u16;
            let mut j = i + 1;
            while j < sorted.len() {
                let diff = sorted[j].wrapping_sub(pid);
                if (1..=16).contains(&diff) {
                    blp |= 1u16 << (diff - 1);
                    j += 1;
                } else {
                    break;
                }
            }
            entries.push(NackEntry { pid, blp });
            i = j;
        }

        Self {
            sender_ssrc,
            media_ssrc,
            entries,
        }
    }

    /// Expands all `PID`/`BLP` entries into the list of lost 16-bit RTP sequence numbers.
    pub fn lost_sequences(&self) -> Vec<u16> {
        let mut out = Vec::new();
        for entry in &self.entries {
            out.push(entry.pid);
            for bit in 0..16u16 {
                if (entry.blp & (1u16 << bit)) != 0 {
                    out.push(entry.pid.wrapping_add(bit + 1));
                }
            }
        }
        out
    }
}

/// RFC 4585 Section 6.3.1 Picture Loss Indication (`PT = 206, FMT = 1`) for ViLTE IDR refresh.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PliPacket {
    /// SSRC of packet sender.
    pub sender_ssrc: u32,
    /// SSRC of media source requested to send an intra-coded frame.
    pub media_ssrc: u32,
}

/// Parsed RTCP packet variants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RtcpPacket {
    /// Sender Report (`PT = 200`).
    SenderReport(SenderReport),
    /// Receiver Report (`PT = 201`).
    ReceiverReport(ReceiverReport),
    /// Source Description (`PT = 202`).
    SourceDescription(SdesPacket),
    /// Goodbye (`PT = 203`).
    Goodbye(ByePacket),
    /// Transport-layer Generic NACK (`PT = 205, FMT = 1`).
    Nack(NackPacket),
    /// Payload-specific Picture Loss Indication (`PT = 206, FMT = 1`).
    Pli(PliPacket),
}

impl RtcpPacket {
    /// Serializes a single RTCP packet into `out`.
    pub fn serialize_into(&self, out: &mut Vec<u8>) -> Result<(), RtcpError> {
        match self {
            Self::SenderReport(sr) => {
                if sr.reports.len() > 31 {
                    return Err(RtcpError::Malformed("SR exceeds 31 reception reports"));
                }
                let body_len = 24 + sr.reports.len() * ReceptionReport::ENCODED_LEN;
                write_rtcp_header(out, sr.reports.len() as u8, RTCP_PT_SR, body_len)?;
                out.extend_from_slice(&sr.ssrc.to_be_bytes());
                out.extend_from_slice(&sr.ntp_sec.to_be_bytes());
                out.extend_from_slice(&sr.ntp_frac.to_be_bytes());
                out.extend_from_slice(&sr.rtp_timestamp.to_be_bytes());
                out.extend_from_slice(&sr.packet_count.to_be_bytes());
                out.extend_from_slice(&sr.octet_count.to_be_bytes());
                for r in &sr.reports {
                    r.serialize_into(out);
                }
                Ok(())
            }
            Self::ReceiverReport(rr) => {
                if rr.reports.len() > 31 {
                    return Err(RtcpError::Malformed("RR exceeds 31 reception reports"));
                }
                let body_len = 4 + rr.reports.len() * ReceptionReport::ENCODED_LEN;
                write_rtcp_header(out, rr.reports.len() as u8, RTCP_PT_RR, body_len)?;
                out.extend_from_slice(&rr.ssrc.to_be_bytes());
                for r in &rr.reports {
                    r.serialize_into(out);
                }
                Ok(())
            }
            Self::SourceDescription(sdes) => {
                if sdes.chunks.len() > 31 {
                    return Err(RtcpError::Malformed("SDES exceeds 31 chunks"));
                }
                let mut body = Vec::new();
                for chunk in &sdes.chunks {
                    body.extend_from_slice(&chunk.ssrc.to_be_bytes());
                    for item in &chunk.items {
                        let bytes = item.text.as_bytes();
                        if bytes.len() > 255 {
                            return Err(RtcpError::Malformed("SDES item text exceeds 255 bytes"));
                        }
                        body.push(item.item_type as u8);
                        body.push(bytes.len() as u8);
                        body.extend_from_slice(bytes);
                    }
                    // End-of-list null octet + pad to 32-bit boundary
                    body.push(0);
                    while body.len() % 4 != 0 {
                        body.push(0);
                    }
                }
                write_rtcp_header(out, sdes.chunks.len() as u8, RTCP_PT_SDES, body.len())?;
                out.extend_from_slice(&body);
                Ok(())
            }
            Self::Goodbye(bye) => {
                if bye.ssrcs.len() > 31 {
                    return Err(RtcpError::Malformed("BYE exceeds 31 SSRCs"));
                }
                let mut body = Vec::with_capacity(bye.ssrcs.len() * 4 + 16);
                for &ssrc in &bye.ssrcs {
                    body.extend_from_slice(&ssrc.to_be_bytes());
                }
                if let Some(reason) = &bye.reason {
                    let bytes = reason.as_bytes();
                    if bytes.len() > 255 {
                        return Err(RtcpError::Malformed("BYE reason exceeds 255 bytes"));
                    }
                    body.push(bytes.len() as u8);
                    body.extend_from_slice(bytes);
                    while body.len() % 4 != 0 {
                        body.push(0);
                    }
                }
                write_rtcp_header(out, bye.ssrcs.len() as u8, RTCP_PT_BYE, body.len())?;
                out.extend_from_slice(&body);
                Ok(())
            }
            Self::Nack(nack) => {
                let body_len = 8 + nack.entries.len() * 4;
                write_rtcp_header(out, RTCP_FMT_NACK, RTCP_PT_RTPFB, body_len)?;
                out.extend_from_slice(&nack.sender_ssrc.to_be_bytes());
                out.extend_from_slice(&nack.media_ssrc.to_be_bytes());
                for entry in &nack.entries {
                    out.extend_from_slice(&entry.pid.to_be_bytes());
                    out.extend_from_slice(&entry.blp.to_be_bytes());
                }
                Ok(())
            }
            Self::Pli(pli) => {
                write_rtcp_header(out, RTCP_FMT_PLI, RTCP_PT_PSFB, 8)?;
                out.extend_from_slice(&pli.sender_ssrc.to_be_bytes());
                out.extend_from_slice(&pli.media_ssrc.to_be_bytes());
                Ok(())
            }
        }
    }

    /// Serializes a compound RTCP packet containing one or more RTCP sub-packets.
    pub fn serialize_compound(packets: &[Self]) -> Result<Vec<u8>, RtcpError> {
        let mut out = Vec::new();
        for pkt in packets {
            pkt.serialize_into(&mut out)?;
        }
        Ok(out)
    }

    /// Parses a compound RTCP datagram into its constituent RTCP packets.
    pub fn parse_compound(buf: &[u8]) -> Result<Vec<Self>, RtcpError> {
        let mut packets = Vec::new();
        let mut offset = 0usize;

        while offset < buf.len() {
            if buf.len() - offset < 4 {
                return Err(RtcpError::Truncated {
                    expected: 4,
                    actual: buf.len() - offset,
                });
            }
            let b0 = buf[offset];
            let version = b0 >> 6;
            if version != RTCP_VERSION {
                return Err(RtcpError::UnsupportedVersion(version));
            }
            let padding = (b0 & 0x20) != 0;
            let count_or_fmt = b0 & 0x1F;
            let pt = buf[offset + 1];
            let length_words = u16::from_be_bytes([buf[offset + 2], buf[offset + 3]]) as usize;
            let packet_len = (length_words + 1) * 4;

            if buf.len() - offset < packet_len {
                return Err(RtcpError::Truncated {
                    expected: packet_len,
                    actual: buf.len() - offset,
                });
            }

            let raw_body = &buf[offset + 4..offset + packet_len];
            let body = if padding {
                if raw_body.is_empty() {
                    return Err(RtcpError::Malformed("RTCP padding flag set on empty body"));
                }
                let pad = raw_body[raw_body.len() - 1] as usize;
                if pad == 0 || pad > raw_body.len() {
                    return Err(RtcpError::Malformed("invalid RTCP padding length"));
                }
                &raw_body[..raw_body.len() - pad]
            } else {
                raw_body
            };

            let pkt = match pt {
                RTCP_PT_SR => parse_sr(count_or_fmt as usize, body)?,
                RTCP_PT_RR => parse_rr(count_or_fmt as usize, body)?,
                RTCP_PT_SDES => parse_sdes(count_or_fmt as usize, body)?,
                RTCP_PT_BYE => parse_bye(count_or_fmt as usize, body)?,
                RTCP_PT_RTPFB if count_or_fmt == RTCP_FMT_NACK => parse_nack(body)?,
                RTCP_PT_PSFB if count_or_fmt == RTCP_FMT_PLI => parse_pli(body)?,
                _ => {
                    return Err(RtcpError::UnsupportedPacketType {
                        pt,
                        fmt: count_or_fmt,
                    });
                }
            };
            packets.push(pkt);
            offset += packet_len;
        }

        Ok(packets)
    }
}

fn write_rtcp_header(
    out: &mut Vec<u8>,
    count_or_fmt: u8,
    pt: u8,
    body_len: usize,
) -> Result<(), RtcpError> {
    if body_len % 4 != 0 {
        return Err(RtcpError::Malformed("RTCP body not 32-bit aligned"));
    }
    let length_words = body_len / 4;
    if length_words > usize::from(u16::MAX) {
        return Err(RtcpError::Malformed("RTCP packet exceeds 64K 32-bit words"));
    }
    let b0 = (RTCP_VERSION << 6) | (count_or_fmt & 0x1F);
    out.push(b0);
    out.push(pt);
    out.extend_from_slice(&(length_words as u16).to_be_bytes());
    Ok(())
}

fn parse_sr(rc: usize, body: &[u8]) -> Result<RtcpPacket, RtcpError> {
    let expected = 24 + rc * ReceptionReport::ENCODED_LEN;
    if body.len() < expected {
        return Err(RtcpError::Truncated {
            expected,
            actual: body.len(),
        });
    }
    let ssrc = u32::from_be_bytes([body[0], body[1], body[2], body[3]]);
    let ntp_sec = u32::from_be_bytes([body[4], body[5], body[6], body[7]]);
    let ntp_frac = u32::from_be_bytes([body[8], body[9], body[10], body[11]]);
    let rtp_timestamp = u32::from_be_bytes([body[12], body[13], body[14], body[15]]);
    let packet_count = u32::from_be_bytes([body[16], body[17], body[18], body[19]]);
    let octet_count = u32::from_be_bytes([body[20], body[21], body[22], body[23]]);

    let mut reports = Vec::with_capacity(rc);
    let mut off = 24;
    for _ in 0..rc {
        reports.push(ReceptionReport::parse(&body[off..off + 24])?);
        off += 24;
    }

    Ok(RtcpPacket::SenderReport(SenderReport {
        ssrc,
        ntp_sec,
        ntp_frac,
        rtp_timestamp,
        packet_count,
        octet_count,
        reports,
    }))
}

fn parse_rr(rc: usize, body: &[u8]) -> Result<RtcpPacket, RtcpError> {
    let expected = 4 + rc * ReceptionReport::ENCODED_LEN;
    if body.len() < expected {
        return Err(RtcpError::Truncated {
            expected,
            actual: body.len(),
        });
    }
    let ssrc = u32::from_be_bytes([body[0], body[1], body[2], body[3]]);
    let mut reports = Vec::with_capacity(rc);
    let mut off = 4;
    for _ in 0..rc {
        reports.push(ReceptionReport::parse(&body[off..off + 24])?);
        off += 24;
    }
    Ok(RtcpPacket::ReceiverReport(ReceiverReport { ssrc, reports }))
}

fn parse_sdes(sc: usize, body: &[u8]) -> Result<RtcpPacket, RtcpError> {
    let mut chunks = Vec::with_capacity(sc);
    let mut off = 0usize;

    for _ in 0..sc {
        if body.len() - off < 4 {
            return Err(RtcpError::Truncated {
                expected: off + 4,
                actual: body.len(),
            });
        }
        let ssrc = u32::from_be_bytes([body[off], body[off + 1], body[off + 2], body[off + 3]]);
        off += 4;
        let mut items = Vec::new();
        loop {
            if off >= body.len() {
                return Err(RtcpError::Malformed("unterminated SDES chunk"));
            }
            let item_type_raw = body[off];
            off += 1;
            if item_type_raw == 0 {
                // Skip remaining 32-bit alignment null octets
                while off % 4 != 0 && off < body.len() {
                    off += 1;
                }
                break;
            }
            if off >= body.len() {
                return Err(RtcpError::Malformed("truncated SDES item length"));
            }
            let len = body[off] as usize;
            off += 1;
            if body.len() - off < len {
                return Err(RtcpError::Truncated {
                    expected: off + len,
                    actual: body.len(),
                });
            }
            let text = std::str::from_utf8(&body[off..off + len])
                .map_err(|_| RtcpError::InvalidUtf8)?
                .to_owned();
            off += len;
            items.push(SdesItem {
                item_type: SdesItemType::from_u8(item_type_raw)?,
                text,
            });
        }
        chunks.push(SdesChunk { ssrc, items });
    }

    Ok(RtcpPacket::SourceDescription(SdesPacket { chunks }))
}

fn parse_bye(sc: usize, body: &[u8]) -> Result<RtcpPacket, RtcpError> {
    let expected = sc * 4;
    if body.len() < expected {
        return Err(RtcpError::Truncated {
            expected,
            actual: body.len(),
        });
    }
    let mut ssrcs = Vec::with_capacity(sc);
    let mut off = 0;
    for _ in 0..sc {
        ssrcs.push(u32::from_be_bytes([
            body[off],
            body[off + 1],
            body[off + 2],
            body[off + 3],
        ]));
        off += 4;
    }

    let reason = if off < body.len() {
        let len = body[off] as usize;
        off += 1;
        if body.len() - off < len {
            return Err(RtcpError::Truncated {
                expected: off + len,
                actual: body.len(),
            });
        }
        let s = std::str::from_utf8(&body[off..off + len])
            .map_err(|_| RtcpError::InvalidUtf8)?
            .to_owned();
        Some(s)
    } else {
        None
    };

    Ok(RtcpPacket::Goodbye(ByePacket { ssrcs, reason }))
}

fn parse_nack(body: &[u8]) -> Result<RtcpPacket, RtcpError> {
    if body.len() < 8 || (body.len() - 8) % 4 != 0 {
        return Err(RtcpError::Malformed("invalid NACK FCI length"));
    }
    let sender_ssrc = u32::from_be_bytes([body[0], body[1], body[2], body[3]]);
    let media_ssrc = u32::from_be_bytes([body[4], body[5], body[6], body[7]]);
    let mut entries = Vec::with_capacity((body.len() - 8) / 4);
    let mut off = 8;
    while off < body.len() {
        let pid = u16::from_be_bytes([body[off], body[off + 1]]);
        let blp = u16::from_be_bytes([body[off + 2], body[off + 3]]);
        entries.push(NackEntry { pid, blp });
        off += 4;
    }
    Ok(RtcpPacket::Nack(NackPacket {
        sender_ssrc,
        media_ssrc,
        entries,
    }))
}

fn parse_pli(body: &[u8]) -> Result<RtcpPacket, RtcpError> {
    if body.len() < 8 {
        return Err(RtcpError::Truncated {
            expected: 8,
            actual: body.len(),
        });
    }
    let sender_ssrc = u32::from_be_bytes([body[0], body[1], body[2], body[3]]);
    let media_ssrc = u32::from_be_bytes([body[4], body[5], body[6], body[7]]);
    Ok(RtcpPacket::Pli(PliPacket {
        sender_ssrc,
        media_ssrc,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_compound_rtcp_roundtrip_all_types() {
        let report = ReceptionReport {
            ssrc: 0x1111_2222,
            fraction_lost: 12,
            cumulative_lost: -3, // negative due to duplicate packets
            highest_seq: 65540,
            jitter: 48,
            last_sr: 0xABCD_1234,
            delay_since_last_sr: 65536,
        };
        let sr = RtcpPacket::SenderReport(SenderReport {
            ssrc: 0xAAAA_BBBB,
            ntp_sec: 3_900_000_000,
            ntp_frac: 0x8000_0000,
            rtp_timestamp: 160_000,
            packet_count: 500,
            octet_count: 16_000,
            reports: vec![report.clone()],
        });
        let rr = RtcpPacket::ReceiverReport(ReceiverReport {
            ssrc: 0xCCCC_DDDD,
            reports: vec![report],
        });
        let sdes = RtcpPacket::SourceDescription(SdesPacket {
            chunks: vec![SdesChunk {
                ssrc: 0xAAAA_BBBB,
                items: vec![
                    SdesItem {
                        item_type: SdesItemType::Cname,
                        text: "volte@ims.yasvara.org".to_owned(),
                    },
                    SdesItem {
                        item_type: SdesItemType::Tool,
                        text: "yasvara-rtp".to_owned(),
                    },
                ],
            }],
        });
        let nack = RtcpPacket::Nack(NackPacket::from_lost_seqs(
            0xCCCC_DDDD,
            0xAAAA_BBBB,
            &[100, 101, 104, 116, 140],
        ));
        let pli = RtcpPacket::Pli(PliPacket {
            sender_ssrc: 0xCCCC_DDDD,
            media_ssrc: 0xAAAA_BBBB,
        });
        let bye = RtcpPacket::Goodbye(ByePacket {
            ssrcs: vec![0xAAAA_BBBB],
            reason: Some("SIP BYE".to_owned()),
        });

        let compound = vec![sr, rr, sdes, nack, pli, bye];
        let wire = RtcpPacket::serialize_compound(&compound).expect("serialize compound");
        let parsed = RtcpPacket::parse_compound(&wire).expect("parse compound");
        assert_eq!(parsed, compound);

        if let RtcpPacket::Nack(ref n) = parsed[3] {
            assert_eq!(n.entries.len(), 2);
            assert_eq!(n.lost_sequences(), vec![100, 101, 104, 116, 140]);
        } else {
            panic!("expected NACK");
        }
    }
}
