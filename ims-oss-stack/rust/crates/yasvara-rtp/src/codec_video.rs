//! ViLTE video RTP payload framing:
//! - H.264 / AVC (RFC 6184: Single NAL, STAP-A, FU-A)
//! - HEVC / H.265 (RFC 7798: Single NAL, AP, FU)

use std::fmt;

/// Default conservative RTP video payload MTU (fits IPv6 + UDP + SRTP inside 1280-byte IMS bearer).
pub const DEFAULT_VIDEO_MTU: usize = 1180;

/// Errors returned during H.264 or HEVC RTP packetization/depacketization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VideoCodecError {
    /// Configured MTU is too small to carry fragmentation headers.
    MtuTooSmall(usize),
    /// Empty or truncated NAL unit / RTP payload.
    Truncated,
    /// Unsupported or malformed NAL packetization type.
    UnsupportedPacketType(u8),
    /// Fragmentation unit sequence violated (e.g., missing Start bit or mid-stream reset).
    MalformedFragment(&'static str),
}

impl fmt::Display for VideoCodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MtuTooSmall(mtu) => write!(f, "video RTP MTU too small: {mtu} bytes"),
            Self::Truncated => write!(f, "video RTP payload truncated"),
            Self::UnsupportedPacketType(t) => write!(f, "unsupported video RTP NAL type: {t}"),
            Self::MalformedFragment(msg) => write!(f, "malformed video fragment: {msg}"),
        }
    }
}

impl std::error::Error for VideoCodecError {}

/// Splits an Annex-B byte stream (`00 00 01` or `00 00 00 01` start codes) into raw NAL units.
pub fn split_annex_b(stream: &[u8]) -> Vec<&[u8]> {
    let mut starts = Vec::new();
    let mut i = 0;
    while i + 2 < stream.len() {
        if stream[i] == 0 && stream[i + 1] == 0 {
            if stream[i + 2] == 1 {
                starts.push((i, i + 3));
                i += 3;
                continue;
            } else if i + 3 < stream.len() && stream[i + 2] == 0 && stream[i + 3] == 1 {
                starts.push((i, i + 4));
                i += 4;
                continue;
            }
        }
        i += 1;
    }

    let mut nalus = Vec::with_capacity(starts.len());
    for idx in 0..starts.len() {
        let data_start = starts[idx].1;
        let data_end = if idx + 1 < starts.len() {
            starts[idx + 1].0
        } else {
            stream.len()
        };
        if data_start < data_end {
            nalus.push(&stream[data_start..data_end]);
        }
    }
    nalus
}

// ============================================================================
// H.264 / AVC (RFC 6184)
// ============================================================================

const H264_STAP_A: u8 = 24;
const H264_FU_A: u8 = 28;

/// RFC 6184 H.264 RTP packetizer supporting Single NAL, STAP-A aggregation, and FU-A fragmentation.
#[derive(Debug, Clone)]
pub struct H264Packetizer {
    mtu: usize,
}

impl H264Packetizer {
    /// Creates an H.264 packetizer with the given maximum RTP payload size in bytes.
    pub fn new(mtu: usize) -> Result<Self, VideoCodecError> {
        if mtu < 16 {
            return Err(VideoCodecError::MtuTooSmall(mtu));
        }
        Ok(Self { mtu })
    }

    /// Packetizes a list of raw H.264 NAL units (no Annex-B start codes) belonging to one access unit.
    ///
    /// - Small consecutive NALUs (e.g., SPS + PPS) are aggregated into **STAP-A** when 2+ fit in `mtu`.
    /// - A single NALU fitting in `mtu` is emitted as a **Single NAL Unit** packet.
    /// - Any NALU exceeding `mtu` is fragmented into **FU-A** packets.
    pub fn packetize(&self, nalus: &[&[u8]]) -> Result<Vec<Vec<u8>>, VideoCodecError> {
        let mut packets = Vec::new();
        let mut i = 0;

        while i < nalus.len() {
            let nalu = nalus[i];
            if nalu.is_empty() {
                return Err(VideoCodecError::Truncated);
            }

            if nalu.len() > self.mtu {
                self.fragment_fu_a(nalu, &mut packets)?;
                i += 1;
                continue;
            }

            // Try to aggregate consecutive small NALUs into STAP-A if at least 2 fit within MTU
            if i + 1 < nalus.len()
                && !nalus[i + 1].is_empty()
                && 1 + (2 + nalu.len()) + (2 + nalus[i + 1].len()) <= self.mtu
                && nalu.len() <= usize::from(u16::MAX)
                && nalus[i + 1].len() <= usize::from(u16::MAX)
            {
                let mut stap = Vec::with_capacity(self.mtu);
                let mut max_nri = 0u8;
                let mut f_bit = 0u8;
                stap.push(H264_STAP_A); // placeholder header

                while i < nalus.len() {
                    let cur = nalus[i];
                    if cur.is_empty() {
                        return Err(VideoCodecError::Truncated);
                    }
                    if cur.len() > usize::from(u16::MAX) || stap.len() + 2 + cur.len() > self.mtu {
                        break;
                    }
                    f_bit |= cur[0] & 0x80;
                    max_nri = max_nri.max(cur[0] & 0x60);
                    stap.extend_from_slice(&(cur.len() as u16).to_be_bytes());
                    stap.extend_from_slice(cur);
                    i += 1;
                }
                stap[0] = f_bit | max_nri | H264_STAP_A;
                packets.push(stap);
            } else {
                // Single NAL Unit packet
                packets.push(nalu.to_vec());
                i += 1;
            }
        }

        Ok(packets)
    }

    fn fragment_fu_a(&self, nalu: &[u8], out: &mut Vec<Vec<u8>>) -> Result<(), VideoCodecError> {
        let header = nalu[0];
        let f_nri = header & 0xE0;
        let nal_type = header & 0x1F;
        let body = &nalu[1..];
        if body.is_empty() {
            return Err(VideoCodecError::Truncated);
        }

        let max_chunk = self.mtu - 2; // 1 byte FU indicator + 1 byte FU header
        let total_chunks = body.len().div_ceil(max_chunk);
        for (idx, chunk) in body.chunks(max_chunk).enumerate() {
            let start = idx == 0;
            let end = idx + 1 == total_chunks;
            let fu_indicator = f_nri | H264_FU_A;
            let fu_header = (u8::from(start) << 7) | (u8::from(end) << 6) | nal_type;

            let mut pkt = Vec::with_capacity(2 + chunk.len());
            pkt.push(fu_indicator);
            pkt.push(fu_header);
            pkt.extend_from_slice(chunk);
            out.push(pkt);
        }
        Ok(())
    }
}

/// RFC 6184 H.264 RTP depacketizer (reassembles Single NAL, STAP-A, and FU-A into complete NALUs).
#[derive(Debug, Default)]
pub struct H264Depacketizer {
    fu_buf: Vec<u8>,
    in_fu: bool,
}

impl H264Depacketizer {
    /// Creates a new H.264 depacketizer.
    pub fn new() -> Self {
        Self::default()
    }

    /// Processes one RTP payload and returns zero or more complete H.264 NAL units.
    pub fn depacketize(&mut self, payload: &[u8]) -> Result<Vec<Vec<u8>>, VideoCodecError> {
        if payload.is_empty() {
            return Err(VideoCodecError::Truncated);
        }
        let nal_type = payload[0] & 0x1F;
        match nal_type {
            1..=23 => {
                self.reset_fu();
                Ok(vec![payload.to_vec()])
            }
            H264_STAP_A => {
                self.reset_fu();
                let mut off = 1usize;
                let mut out = Vec::new();
                while off < payload.len() {
                    if payload.len() - off < 2 {
                        return Err(VideoCodecError::Truncated);
                    }
                    let len = u16::from_be_bytes([payload[off], payload[off + 1]]) as usize;
                    off += 2;
                    if len == 0 || payload.len() - off < len {
                        return Err(VideoCodecError::Truncated);
                    }
                    out.push(payload[off..off + len].to_vec());
                    off += len;
                }
                Ok(out)
            }
            H264_FU_A => {
                if payload.len() < 3 {
                    return Err(VideoCodecError::Truncated);
                }
                let fu_indicator = payload[0];
                let fu_header = payload[1];
                let start = (fu_header & 0x80) != 0;
                let end = (fu_header & 0x40) != 0;
                let orig_type = fu_header & 0x1F;

                if start {
                    self.fu_buf.clear();
                    let reconstructed_hdr = (fu_indicator & 0xE0) | orig_type;
                    self.fu_buf.push(reconstructed_hdr);
                    self.fu_buf.extend_from_slice(&payload[2..]);
                    self.in_fu = true;
                } else {
                    if !self.in_fu {
                        return Err(VideoCodecError::MalformedFragment(
                            "received FU-A continuation without Start fragment",
                        ));
                    }
                    self.fu_buf.extend_from_slice(&payload[2..]);
                }

                if end {
                    self.in_fu = false;
                    Ok(vec![std::mem::take(&mut self.fu_buf)])
                } else {
                    Ok(Vec::new())
                }
            }
            other => Err(VideoCodecError::UnsupportedPacketType(other)),
        }
    }

    fn reset_fu(&mut self) {
        self.fu_buf.clear();
        self.in_fu = false;
    }
}

// ============================================================================
// HEVC / H.265 (RFC 7798)
// ============================================================================

const HEVC_AP: u8 = 48;
const HEVC_FU: u8 = 49;

#[inline]
fn hevc_nal_type(hdr0: u8) -> u8 {
    (hdr0 >> 1) & 0x3F
}

/// RFC 7798 HEVC/H.265 RTP packetizer supporting Single NAL, AP (type 48), and FU (type 49).
#[derive(Debug, Clone)]
pub struct HevcPacketizer {
    mtu: usize,
}

impl HevcPacketizer {
    /// Creates an HEVC packetizer with the given maximum RTP payload size in bytes.
    pub fn new(mtu: usize) -> Result<Self, VideoCodecError> {
        if mtu < 16 {
            return Err(VideoCodecError::MtuTooSmall(mtu));
        }
        Ok(Self { mtu })
    }

    /// Packetizes a list of raw HEVC NAL units (each starting with its 2-byte NAL header).
    pub fn packetize(&self, nalus: &[&[u8]]) -> Result<Vec<Vec<u8>>, VideoCodecError> {
        let mut packets = Vec::new();
        let mut i = 0;

        while i < nalus.len() {
            let nalu = nalus[i];
            if nalu.len() < 2 {
                return Err(VideoCodecError::Truncated);
            }

            if nalu.len() > self.mtu {
                self.fragment_fu(nalu, &mut packets)?;
                i += 1;
                continue;
            }

            // Aggregate 2+ small NALUs (e.g., VPS + SPS + PPS) into an AP (type 48)
            if i + 1 < nalus.len()
                && nalus[i + 1].len() >= 2
                && 2 + (2 + nalu.len()) + (2 + nalus[i + 1].len()) <= self.mtu
                && nalu.len() <= usize::from(u16::MAX)
                && nalus[i + 1].len() <= usize::from(u16::MAX)
            {
                let mut ap = Vec::with_capacity(self.mtu);
                ap.push(0);
                ap.push(0);
                let mut f_bit = 0u8;
                let mut min_layer_id = 0x3Fu8;
                let mut min_tid = 0x07u8;

                while i < nalus.len() {
                    let cur = nalus[i];
                    if cur.len() < 2 {
                        return Err(VideoCodecError::Truncated);
                    }
                    if cur.len() > usize::from(u16::MAX) || ap.len() + 2 + cur.len() > self.mtu {
                        break;
                    }
                    f_bit |= cur[0] & 0x80;
                    let layer_id = ((cur[0] & 0x01) << 5) | (cur[1] >> 3);
                    let tid = cur[1] & 0x07;
                    min_layer_id = min_layer_id.min(layer_id);
                    min_tid = min_tid.min(tid);

                    ap.extend_from_slice(&(cur.len() as u16).to_be_bytes());
                    ap.extend_from_slice(cur);
                    i += 1;
                }
                ap[0] = f_bit | (HEVC_AP << 1) | ((min_layer_id >> 5) & 0x01);
                ap[1] = ((min_layer_id & 0x1F) << 3) | (min_tid & 0x07);
                packets.push(ap);
            } else {
                packets.push(nalu.to_vec());
                i += 1;
            }
        }

        Ok(packets)
    }

    fn fragment_fu(&self, nalu: &[u8], out: &mut Vec<Vec<u8>>) -> Result<(), VideoCodecError> {
        let hdr0 = nalu[0];
        let hdr1 = nalu[1];
        let orig_type = hevc_nal_type(hdr0);
        let body = &nalu[2..];
        if body.is_empty() {
            return Err(VideoCodecError::Truncated);
        }

        // PayloadHdr: keep F, LayerId, TID; set Type = 49 (FU)
        let payload_hdr0 = (hdr0 & 0x81) | (HEVC_FU << 1);
        let payload_hdr1 = hdr1;

        let max_chunk = self.mtu - 3; // 2-byte PayloadHdr + 1-byte FU header
        let total_chunks = body.len().div_ceil(max_chunk);
        for (idx, chunk) in body.chunks(max_chunk).enumerate() {
            let start = idx == 0;
            let end = idx + 1 == total_chunks;
            let fu_hdr = (u8::from(start) << 7) | (u8::from(end) << 6) | (orig_type & 0x3F);

            let mut pkt = Vec::with_capacity(3 + chunk.len());
            pkt.push(payload_hdr0);
            pkt.push(payload_hdr1);
            pkt.push(fu_hdr);
            pkt.extend_from_slice(chunk);
            out.push(pkt);
        }
        Ok(())
    }
}

/// RFC 7798 HEVC/H.265 RTP depacketizer (reassembles Single NAL, AP, and FU into complete NALUs).
#[derive(Debug, Default)]
pub struct HevcDepacketizer {
    fu_buf: Vec<u8>,
    in_fu: bool,
}

impl HevcDepacketizer {
    /// Creates a new HEVC depacketizer.
    pub fn new() -> Self {
        Self::default()
    }

    /// Processes one RTP payload and returns zero or more complete HEVC NAL units.
    pub fn depacketize(&mut self, payload: &[u8]) -> Result<Vec<Vec<u8>>, VideoCodecError> {
        if payload.len() < 2 {
            return Err(VideoCodecError::Truncated);
        }
        let nal_type = hevc_nal_type(payload[0]);
        match nal_type {
            0..=47 => {
                self.reset_fu();
                Ok(vec![payload.to_vec()])
            }
            HEVC_AP => {
                self.reset_fu();
                let mut off = 2usize;
                let mut out = Vec::new();
                while off < payload.len() {
                    if payload.len() - off < 2 {
                        return Err(VideoCodecError::Truncated);
                    }
                    let len = u16::from_be_bytes([payload[off], payload[off + 1]]) as usize;
                    off += 2;
                    if len < 2 || payload.len() - off < len {
                        return Err(VideoCodecError::Truncated);
                    }
                    out.push(payload[off..off + len].to_vec());
                    off += len;
                }
                Ok(out)
            }
            HEVC_FU => {
                if payload.len() < 4 {
                    return Err(VideoCodecError::Truncated);
                }
                let fu_hdr = payload[2];
                let start = (fu_hdr & 0x80) != 0;
                let end = (fu_hdr & 0x40) != 0;
                let orig_type = fu_hdr & 0x3F;

                if start {
                    self.fu_buf.clear();
                    let orig_hdr0 = (payload[0] & 0x81) | (orig_type << 1);
                    let orig_hdr1 = payload[1];
                    self.fu_buf.push(orig_hdr0);
                    self.fu_buf.push(orig_hdr1);
                    self.fu_buf.extend_from_slice(&payload[3..]);
                    self.in_fu = true;
                } else {
                    if !self.in_fu {
                        return Err(VideoCodecError::MalformedFragment(
                            "received HEVC FU continuation without Start fragment",
                        ));
                    }
                    self.fu_buf.extend_from_slice(&payload[3..]);
                }

                if end {
                    self.in_fu = false;
                    Ok(vec![std::mem::take(&mut self.fu_buf)])
                } else {
                    Ok(Vec::new())
                }
            }
            other => Err(VideoCodecError::UnsupportedPacketType(other)),
        }
    }

    fn reset_fu(&mut self) {
        self.fu_buf.clear();
        self.in_fu = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_annex_b_split() {
        let bs = [0, 0, 0, 1, 0x67, 0x42, 0x00, 0x00, 0x01, 0x68, 0xCE];
        let nalus = split_annex_b(&bs);
        assert_eq!(nalus.len(), 2);
        assert_eq!(nalus[0], &[0x67, 0x42]);
        assert_eq!(nalus[1], &[0x68, 0xCE]);
    }

    #[test]
    fn test_h264_single_stap_a_and_fu_a_roundtrip() {
        let sps = vec![0x67u8, 0x64, 0x00, 0x28, 0xAC]; // 5 bytes
        let pps = vec![0x68u8, 0xEE, 0x3C, 0x80]; // 4 bytes
        let mut idr = vec![0x65u8]; // IDR slice header
        idr.extend((0..300u32).map(|i| (i & 0xFF) as u8)); // 301 bytes -> will fragment into FU-A

        let p = H264Packetizer::new(100).expect("mtu");
        let rtp_payloads = p.packetize(&[&sps, &pps, &idr]).expect("packetize");

        // Packet 0 should be STAP-A (SPS + PPS), followed by 4 FU-A packets for 300-byte IDR body
        assert_eq!(rtp_payloads[0][0] & 0x1F, H264_STAP_A);
        assert_eq!(rtp_payloads[1][0] & 0x1F, H264_FU_A);
        assert!(rtp_payloads.len() >= 5);

        let mut dep = H264Depacketizer::new();
        let mut recovered = Vec::new();
        for pkt in &rtp_payloads {
            recovered.extend(dep.depacketize(pkt).expect("depacketize"));
        }
        assert_eq!(recovered, vec![sps, pps, idr]);
    }

    #[test]
    fn test_hevc_single_ap_and_fu_roundtrip() {
        // VPS (type 32 -> 0x40, 0x01), SPS (type 33 -> 0x42, 0x01), PPS (type 34 -> 0x44, 0x01)
        let vps = vec![0x40u8, 0x01, 0x0C, 0x01, 0xFF];
        let sps = vec![0x42u8, 0x01, 0x01, 0x01, 0x60];
        let pps = vec![0x44u8, 0x01, 0xC1, 0x72];
        // IDR_W_RADL (type 19 -> (19 << 1) = 0x26, tid=1 -> 0x01)
        let mut idr = vec![0x26u8, 0x01];
        idr.extend((0..280u32).map(|i| ((i * 7) & 0xFF) as u8));

        let p = HevcPacketizer::new(100).expect("mtu");
        let rtp_payloads = p.packetize(&[&vps, &sps, &pps, &idr]).expect("packetize");

        assert_eq!(hevc_nal_type(rtp_payloads[0][0]), HEVC_AP);
        assert_eq!(hevc_nal_type(rtp_payloads[1][0]), HEVC_FU);

        let mut dep = HevcDepacketizer::new();
        let mut recovered = Vec::new();
        for pkt in &rtp_payloads {
            recovered.extend(dep.depacketize(pkt).expect("depacketize"));
        }
        assert_eq!(recovered, vec![vps, sps, pps, idr]);
    }
}
