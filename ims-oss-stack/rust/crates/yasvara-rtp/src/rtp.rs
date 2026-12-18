//! RFC 3550 RTP packetizer, depacketizer, and sequence/jitter statistics tracker.

use std::fmt;

use crate::neon_media::{host_words_to_rtp_header_bytes, rtp_header_bytes_to_host_words};

/// Current RTP protocol version defined by RFC 3550.
pub const RTP_VERSION: u8 = 2;

/// Minimum fixed RTP header size in bytes.
pub const RTP_FIXED_HEADER_LEN: usize = 12;

/// Maximum number of CSRC identifiers allowed by the 4-bit CC field.
pub const RTP_MAX_CSRC_COUNT: usize = 15;

/// Errors returned while parsing or serializing RTP packets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RtpError {
    /// Input buffer is shorter than the required header or payload length.
    Truncated {
        /// Minimum expected length in bytes.
        expected: usize,
        /// Actual available length in bytes.
        actual: usize,
    },
    /// RTP version field is not equal to 2.
    UnsupportedVersion(u8),
    /// Payload type exceeds the 7-bit range (`0..=127`).
    InvalidPayloadType(u8),
    /// Too many CSRCs (> 15).
    TooManyCsrcs(usize),
    /// Header extension byte length is not a multiple of 4 or exceeds 262140 bytes.
    InvalidExtensionLength(usize),
    /// Padding bit is set, but the trailing padding count is zero or exceeds payload length.
    InvalidPadding(u8),
}

impl fmt::Display for RtpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated { expected, actual } => {
                write!(f, "RTP packet truncated: expected at least {expected} bytes, got {actual}")
            }
            Self::UnsupportedVersion(v) => write!(f, "unsupported RTP version: {v}"),
            Self::InvalidPayloadType(pt) => write!(f, "invalid 7-bit RTP payload type: {pt}"),
            Self::TooManyCsrcs(n) => write!(f, "too many CSRCs ({n}, max {RTP_MAX_CSRC_COUNT})"),
            Self::InvalidExtensionLength(n) => {
                write!(f, "invalid RTP header extension length: {n} bytes")
            }
            Self::InvalidPadding(p) => write!(f, "invalid RTP padding byte count: {p}"),
        }
    }
}

impl std::error::Error for RtpError {}

/// Optional RFC 3550 Section 5.3.1 RTP header extension.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RtpExtension {
    /// 16-bit profile-specific identifier (e.g., `0xBEDE` for RFC 8285 one-byte extensions).
    pub profile: u16,
    /// Extension payload bytes (must be a multiple of 4 bytes).
    pub data: Vec<u8>,
}

/// Parsed RFC 3550 RTP header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RtpHeader {
    /// RTP version (always 2).
    pub version: u8,
    /// Padding flag (`P`).
    pub padding: bool,
    /// Marker bit (`M`).
    pub marker: bool,
    /// 7-bit payload type (`PT`).
    pub payload_type: u8,
    /// 16-bit sequence number.
    pub sequence_number: u16,
    /// 32-bit media timestamp.
    pub timestamp: u32,
    /// 32-bit synchronization source identifier.
    pub ssrc: u32,
    /// Contributing source identifiers (0..=15).
    pub csrcs: Vec<u32>,
    /// Optional header extension.
    pub extension: Option<RtpExtension>,
}

impl RtpHeader {
    /// Creates a standard RFC 3550 v2 RTP header with no CSRCs or extensions.
    pub fn new(payload_type: u8, sequence_number: u16, timestamp: u32, ssrc: u32) -> Self {
        Self {
            version: RTP_VERSION,
            padding: false,
            marker: false,
            payload_type: payload_type & 0x7F,
            sequence_number,
            timestamp,
            ssrc,
            csrcs: Vec::new(),
            extension: None,
        }
    }

    /// Returns the serialized byte length of this header.
    pub fn encoded_len(&self) -> usize {
        let ext_len = self.extension.as_ref().map_or(0, |e| 4 + e.data.len());
        RTP_FIXED_HEADER_LEN + self.csrcs.len() * 4 + ext_len
    }
}

/// Complete RFC 3550 RTP packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RtpPacket {
    /// Parsed RTP header.
    pub header: RtpHeader,
    /// Media payload bytes (excluding trailing RTP padding).
    pub payload: Vec<u8>,
    /// Number of padding bytes appended on the wire (0 if `header.padding == false`).
    pub padding_len: u8,
}

impl RtpPacket {
    /// Constructs a new unpadded RTP packet.
    pub fn new(header: RtpHeader, payload: Vec<u8>) -> Self {
        Self {
            header,
            payload,
            padding_len: 0,
        }
    }

    /// Parses a wire-format RFC 3550 RTP packet from a byte slice.
    pub fn parse(buf: &[u8]) -> Result<Self, RtpError> {
        if buf.len() < RTP_FIXED_HEADER_LEN {
            return Err(RtpError::Truncated {
                expected: RTP_FIXED_HEADER_LEN,
                actual: buf.len(),
            });
        }

        let fixed: [u8; 12] = buf[..12].try_into().expect("slice length checked");
        let [w0, timestamp, ssrc] = rtp_header_bytes_to_host_words(&fixed);

        let b0 = (w0 >> 24) as u8;
        let b1 = ((w0 >> 16) & 0xFF) as u8;
        let sequence_number = (w0 & 0xFFFF) as u16;

        let version = b0 >> 6;
        if version != RTP_VERSION {
            return Err(RtpError::UnsupportedVersion(version));
        }

        let padding = (b0 & 0x20) != 0;
        let has_extension = (b0 & 0x10) != 0;
        let csrc_count = (b0 & 0x0F) as usize;
        let marker = (b1 & 0x80) != 0;
        let payload_type = b1 & 0x7F;

        let mut offset = RTP_FIXED_HEADER_LEN;
        let csrc_bytes = csrc_count * 4;
        if buf.len() < offset + csrc_bytes {
            return Err(RtpError::Truncated {
                expected: offset + csrc_bytes,
                actual: buf.len(),
            });
        }

        let mut csrcs = Vec::with_capacity(csrc_count);
        for _ in 0..csrc_count {
            let csrc = u32::from_be_bytes([
                buf[offset],
                buf[offset + 1],
                buf[offset + 2],
                buf[offset + 3],
            ]);
            csrcs.push(csrc);
            offset += 4;
        }

        let extension = if has_extension {
            if buf.len() < offset + 4 {
                return Err(RtpError::Truncated {
                    expected: offset + 4,
                    actual: buf.len(),
                });
            }
            let profile = u16::from_be_bytes([buf[offset], buf[offset + 1]]);
            let ext_words = u16::from_be_bytes([buf[offset + 2], buf[offset + 3]]) as usize;
            offset += 4;
            let ext_bytes = ext_words * 4;
            if buf.len() < offset + ext_bytes {
                return Err(RtpError::Truncated {
                    expected: offset + ext_bytes,
                    actual: buf.len(),
                });
            }
            let data = buf[offset..offset + ext_bytes].to_vec();
            offset += ext_bytes;
            Some(RtpExtension { profile, data })
        } else {
            None
        };

        let mut payload_end = buf.len();
        let padding_len = if padding {
            if payload_end <= offset {
                return Err(RtpError::InvalidPadding(0));
            }
            let pad = buf[payload_end - 1];
            if pad == 0 || (pad as usize) > (payload_end - offset) {
                return Err(RtpError::InvalidPadding(pad));
            }
            payload_end -= pad as usize;
            pad
        } else {
            0
        };

        let header = RtpHeader {
            version,
            padding,
            marker,
            payload_type,
            sequence_number,
            timestamp,
            ssrc,
            csrcs,
            extension,
        };

        Ok(Self {
            header,
            payload: buf[offset..payload_end].to_vec(),
            padding_len,
        })
    }

    /// Serializes this RTP packet into `out`, returning the number of bytes written.
    pub fn serialize_into(&self, out: &mut Vec<u8>) -> Result<usize, RtpError> {
        if self.header.version != RTP_VERSION {
            return Err(RtpError::UnsupportedVersion(self.header.version));
        }
        if self.header.payload_type > 127 {
            return Err(RtpError::InvalidPayloadType(self.header.payload_type));
        }
        if self.header.csrcs.len() > RTP_MAX_CSRC_COUNT {
            return Err(RtpError::TooManyCsrcs(self.header.csrcs.len()));
        }
        if let Some(ext) = &self.header.extension {
            if ext.data.len() % 4 != 0 || ext.data.len() / 4 > usize::from(u16::MAX) {
                return Err(RtpError::InvalidExtensionLength(ext.data.len()));
            }
        }
        let use_padding = self.header.padding || self.padding_len > 0;
        let pad_len = if use_padding {
            if self.padding_len == 0 {
                return Err(RtpError::InvalidPadding(0));
            }
            self.padding_len
        } else {
            0
        };

        let start_len = out.len();
        let total = self.header.encoded_len() + self.payload.len() + usize::from(pad_len);
        out.reserve(total);

        let b0 = (RTP_VERSION << 6)
            | (u8::from(use_padding) << 5)
            | (u8::from(self.header.extension.is_some()) << 4)
            | (self.header.csrcs.len() as u8 & 0x0F);
        let b1 = (u8::from(self.header.marker) << 7) | (self.header.payload_type & 0x7F);
        let w0 = (u32::from(b0) << 24)
            | (u32::from(b1) << 16)
            | u32::from(self.header.sequence_number);

        let fixed = host_words_to_rtp_header_bytes([w0, self.header.timestamp, self.header.ssrc]);
        out.extend_from_slice(&fixed);

        for &csrc in &self.header.csrcs {
            out.extend_from_slice(&csrc.to_be_bytes());
        }

        if let Some(ext) = &self.header.extension {
            out.extend_from_slice(&ext.profile.to_be_bytes());
            let words = (ext.data.len() / 4) as u16;
            out.extend_from_slice(&words.to_be_bytes());
            out.extend_from_slice(&ext.data);
        }

        out.extend_from_slice(&self.payload);

        if pad_len > 0 {
            let zeros = usize::from(pad_len - 1);
            out.resize(out.len() + zeros, 0);
            out.push(pad_len);
        }

        Ok(out.len() - start_len)
    }

    /// Serializes this RTP packet into a newly allocated byte vector.
    pub fn to_bytes(&self) -> Result<Vec<u8>, RtpError> {
        let mut buf = Vec::new();
        self.serialize_into(&mut buf)?;
        Ok(buf)
    }
}

/// Stateful RFC 3550 RTP packetizer for a single media stream.
#[derive(Debug, Clone)]
pub struct RtpPacketizer {
    ssrc: u32,
    payload_type: u8,
    next_seq: u16,
    timestamp: u32,
}

impl RtpPacketizer {
    /// Creates a new RTP packetizer with explicit initial sequence number and timestamp.
    pub fn new(ssrc: u32, payload_type: u8, initial_seq: u16, initial_timestamp: u32) -> Self {
        Self {
            ssrc,
            payload_type: payload_type & 0x7F,
            next_seq: initial_seq,
            timestamp: initial_timestamp,
        }
    }

    /// Returns the SSRC of this stream.
    pub fn ssrc(&self) -> u32 {
        self.ssrc
    }

    /// Returns the next sequence number that will be assigned.
    pub fn next_seq(&self) -> u16 {
        self.next_seq
    }

    /// Returns the current RTP timestamp.
    pub fn timestamp(&self) -> u32 {
        self.timestamp
    }

    /// Builds an RTP packet using the current timestamp and advances the sequence number by 1.
    ///
    /// `timestamp_step` is added to the internal timestamp *after* creating this packet,
    /// allowing multi-packet video frames to pass `0` for non-final fragments and the frame
    /// step on the final fragment.
    pub fn packetize(
        &mut self,
        payload: Vec<u8>,
        marker: bool,
        timestamp_step: u32,
    ) -> RtpPacket {
        let mut header = RtpHeader::new(self.payload_type, self.next_seq, self.timestamp, self.ssrc);
        header.marker = marker;
        self.next_seq = self.next_seq.wrapping_add(1);
        self.timestamp = self.timestamp.wrapping_add(timestamp_step);
        RtpPacket::new(header, payload)
    }
}

/// RFC 3550 Appendix A.1 sequence number wraparound and Section 6.4.1 jitter tracker.
#[derive(Debug, Clone)]
pub struct RtpSeqTracker {
    initialized: bool,
    base_seq: u16,
    max_seq: u16,
    cycles: u32,
    received: u32,
    expected_prior: u32,
    received_prior: u32,
    transit: i64,
    jitter_q4: f64,
}

impl Default for RtpSeqTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl RtpSeqTracker {
    /// Creates a new uninitialized sequence tracker.
    pub fn new() -> Self {
        Self {
            initialized: false,
            base_seq: 0,
            max_seq: 0,
            cycles: 0,
            received: 0,
            expected_prior: 0,
            received_prior: 0,
            transit: 0,
            jitter_q4: 0.0,
        }
    }

    /// Records a received RTP packet with `seq`, `rtp_timestamp`, and local `arrival_rtp_units`
    /// (arrival time converted to the media RTP clock rate).
    ///
    /// Returns the extended 32-bit sequence number.
    pub fn update(&mut self, seq: u16, rtp_timestamp: u32, arrival_rtp_units: u32) -> u32 {
        if !self.initialized {
            self.initialized = true;
            self.base_seq = seq;
            self.max_seq = seq;
            self.cycles = 0;
            self.received = 1;
            self.transit = i64::from(arrival_rtp_units) - i64::from(rtp_timestamp);
            self.jitter_q4 = 0.0;
            return u32::from(seq);
        }

        let udelta = seq.wrapping_sub(self.max_seq);
        let ext_seq = if udelta < 3000 {
            // In order, with permissible gap
            if seq < self.max_seq {
                self.cycles = self.cycles.wrapping_add(1 << 16);
            }
            self.max_seq = seq;
            self.cycles | u32::from(seq)
        } else if udelta <= 65535 - 100 {
            // Large jump; treat as out-of-order/wraparound relative to current cycle
            if seq > self.max_seq {
                self.cycles.wrapping_sub(1 << 16) | u32::from(seq)
            } else {
                self.cycles | u32::from(seq)
            }
        } else {
            // Duplicate or slightly reordered packet (within 100 packets behind max_seq)
            if seq > self.max_seq {
                self.cycles.wrapping_sub(1 << 16) | u32::from(seq)
            } else {
                self.cycles | u32::from(seq)
            }
        };

        self.received = self.received.wrapping_add(1);

        // RFC 3550 Section 6.4.1 interarrival jitter estimator
        let transit = i64::from(arrival_rtp_units) - i64::from(rtp_timestamp);
        let d = (transit - self.transit).unsigned_abs() as f64;
        self.transit = transit;
        self.jitter_q4 += (d - self.jitter_q4) / 16.0;

        ext_seq
    }

    /// Extended highest sequence number received (`cycles | max_seq`).
    pub fn extended_max_seq(&self) -> u32 {
        self.cycles | u32::from(self.max_seq)
    }

    /// Total number of packets received.
    pub fn received(&self) -> u32 {
        self.received
    }

    /// Cumulative number of packets lost (RFC 3550 Appendix A.3, 24-bit signed clamped).
    pub fn cumulative_lost(&self) -> i32 {
        if !self.initialized {
            return 0;
        }
        let expected = self.extended_max_seq().wrapping_sub(u32::from(self.base_seq)) + 1;
        let lost = (expected as i64) - (self.received as i64);
        lost.clamp(-(1 << 23), (1 << 23) - 1) as i32
    }

    /// Computes interval fraction lost (`0..=255`, fixed point / 256) and updates prior counters.
    pub fn take_fraction_lost(&mut self) -> u8 {
        if !self.initialized {
            return 0;
        }
        let expected = self.extended_max_seq().wrapping_sub(u32::from(self.base_seq)) + 1;
        let expected_interval = expected.wrapping_sub(self.expected_prior);
        self.expected_prior = expected;
        let received_interval = self.received.wrapping_sub(self.received_prior);
        self.received_prior = self.received;
        let lost_interval = (expected_interval as i64) - (received_interval as i64);
        if expected_interval == 0 || lost_interval <= 0 {
            0
        } else {
            (((lost_interval as u64) << 8) / u64::from(expected_interval)).min(255) as u8
        }
    }

    /// Interarrival jitter in RTP timestamp units.
    pub fn jitter(&self) -> u32 {
        self.jitter_q4.round().max(0.0) as u32
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rtp_roundtrip_with_csrc_extension_and_padding() {
        let mut hdr = RtpHeader::new(97, 65535, 0x1122_3344, 0xAABB_CCDD);
        hdr.marker = true;
        hdr.padding = true;
        hdr.csrcs = vec![0x0102_0304, 0x0506_0708];
        hdr.extension = Some(RtpExtension {
            profile: 0xBEDE,
            data: vec![0x10, 0xAA, 0x00, 0x00],
        });

        let pkt = RtpPacket {
            header: hdr,
            payload: vec![1, 2, 3, 4, 5],
            padding_len: 3,
        };

        let wire = pkt.to_bytes().expect("serialize");
        assert_eq!(wire.len(), 12 + 8 + 8 + 5 + 3);
        let parsed = RtpPacket::parse(&wire).expect("parse");
        assert_eq!(parsed, pkt);
    }

    #[test]
    fn test_rtp_packetizer_wraparound_and_seq_tracker() {
        let mut p = RtpPacketizer::new(0x1234_5678, 96, 65534, 1000);
        let mut tracker = RtpSeqTracker::new();

        let p0 = p.packetize(vec![0xAA], true, 320);
        let p1 = p.packetize(vec![0xBB], false, 320);
        let _p2_lost = p.packetize(vec![0xCC], false, 320); // seq 0 lost
        let p3 = p.packetize(vec![0xDD], false, 320); // seq 1

        assert_eq!(p0.header.sequence_number, 65534);
        assert_eq!(p1.header.sequence_number, 65535);
        assert_eq!(p3.header.sequence_number, 1);

        assert_eq!(tracker.update(p0.header.sequence_number, p0.header.timestamp, 1000), 65534);
        assert_eq!(tracker.update(p1.header.sequence_number, p1.header.timestamp, 1320), 65535);
        assert_eq!(tracker.update(p3.header.sequence_number, p3.header.timestamp, 1980), 65537);

        assert_eq!(tracker.cumulative_lost(), 1);
        assert_eq!(tracker.take_fraction_lost(), 64); // 1/4 = 64/256
        assert!(tracker.jitter() > 0);
    }

    #[test]
    fn test_rtp_rejects_invalid_version_and_padding() {
        let mut bad = [0u8; 12];
        bad[0] = 0x40; // version 1
        assert_eq!(RtpPacket::parse(&bad), Err(RtpError::UnsupportedVersion(1)));

        let mut bad_pad = [0u8; 14];
        bad_pad[0] = 0xA0; // v=2, P=1
        bad_pad[13] = 5; // padding > remaining 2 bytes
        assert_eq!(RtpPacket::parse(&bad_pad), Err(RtpError::InvalidPadding(5)));
    }
}
