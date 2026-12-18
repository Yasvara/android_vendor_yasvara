//! Audio RTP payload framing for VoLTE:
//! - AMR-WB (RFC 4867 octet-aligned and bandwidth-efficient modes)
//! - EVS (3GPP TS 26.445 compact and header-full formats)
//! - DTMF telephone-event (RFC 4733)

use std::fmt;

/// Errors returned while parsing or packing audio RTP payloads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AudioCodecError {
    /// Payload buffer is shorter than expected.
    Truncated,
    /// Unrecognized codec mode or frame type index.
    InvalidMode(u8),
    /// Frame bit/byte length does not match the declared mode.
    InvalidFrameLength {
        /// Expected byte length.
        expected: usize,
        /// Actual byte length.
        actual: usize,
    },
    /// Compact EVS payload size did not match any 3GPP TS 26.445 table entry.
    UnknownCompactSize(usize),
    /// Invalid RFC 4733 DTMF parameter.
    InvalidDtmf(&'static str),
}

impl fmt::Display for AudioCodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => write!(f, "audio RTP payload truncated"),
            Self::InvalidMode(m) => write!(f, "invalid audio codec mode/FT: {m}"),
            Self::InvalidFrameLength { expected, actual } => {
                write!(f, "invalid frame length: expected {expected} bytes, got {actual}")
            }
            Self::UnknownCompactSize(n) => {
                write!(f, "unknown 3GPP TS 26.445 EVS compact payload size: {n} bytes")
            }
            Self::InvalidDtmf(msg) => write!(f, "invalid RFC 4733 DTMF event: {msg}"),
        }
    }
}

impl std::error::Error for AudioCodecError {}

// ============================================================================
// AMR-WB (RFC 4867)
// ============================================================================

/// AMR-WB Frame Type (`FT`) per RFC 4867 / 3GPP TS 26.201.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum AmrWbMode {
    /// 6.60 kbps (132 bits / 17 bytes).
    Mode0 = 0,
    /// 8.85 kbps (177 bits / 23 bytes).
    Mode1 = 1,
    /// 12.65 kbps (253 bits / 32 bytes).
    Mode2 = 2,
    /// 14.25 kbps (285 bits / 36 bytes).
    Mode3 = 3,
    /// 15.85 kbps (317 bits / 40 bytes).
    Mode4 = 4,
    /// 18.25 kbps (365 bits / 46 bytes).
    Mode5 = 5,
    /// 19.85 kbps (397 bits / 50 bytes).
    Mode6 = 6,
    /// 23.05 kbps (461 bits / 58 bytes).
    Mode7 = 7,
    /// 23.85 kbps (477 bits / 60 bytes).
    Mode8 = 8,
    /// AMR-WB SID comfort noise (40 bits / 5 bytes).
    Sid = 9,
    /// No data / empty frame (0 bits).
    NoData = 15,
}

impl AmrWbMode {
    /// Parses a 4-bit `FT` field into an [`AmrWbMode`].
    pub fn from_ft(ft: u8) -> Result<Self, AudioCodecError> {
        match ft {
            0 => Ok(Self::Mode0),
            1 => Ok(Self::Mode1),
            2 => Ok(Self::Mode2),
            3 => Ok(Self::Mode3),
            4 => Ok(Self::Mode4),
            5 => Ok(Self::Mode5),
            6 => Ok(Self::Mode6),
            7 => Ok(Self::Mode7),
            8 => Ok(Self::Mode8),
            9 => Ok(Self::Sid),
            15 => Ok(Self::NoData),
            other => Err(AudioCodecError::InvalidMode(other)),
        }
    }

    /// Exact number of speech/SID bits for this AMR-WB frame type.
    pub const fn speech_bits(self) -> usize {
        match self {
            Self::Mode0 => 132,
            Self::Mode1 => 177,
            Self::Mode2 => 253,
            Self::Mode3 => 285,
            Self::Mode4 => 317,
            Self::Mode5 => 365,
            Self::Mode6 => 397,
            Self::Mode7 => 461,
            Self::Mode8 => 477,
            Self::Sid => 40,
            Self::NoData => 0,
        }
    }

    /// Number of bytes required to hold this frame in octet-aligned form (`ceil(bits / 8)`).
    pub const fn speech_bytes(self) -> usize {
        self.speech_bits().div_ceil(8)
    }
}

/// A single AMR-WB frame inside an RFC 4867 payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AmrWbFrame {
    /// Frame type / bitrate mode.
    pub mode: AmrWbMode,
    /// Frame quality indicator (`Q = true` means undamaged frame).
    pub quality_ok: bool,
    /// MSB-first speech bits stored in `mode.speech_bytes()` bytes (trailing unused bits zeroed).
    pub data: Vec<u8>,
}

/// Parsed RFC 4867 AMR-WB RTP payload (supports 1 or more aggregated 20 ms frames).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AmrWbPacket {
    /// 4-bit Codec Mode Request (`0..=8` or `15` for no request).
    pub cmr: u8,
    /// Sequence of AMR-WB frames carried in this RTP packet.
    pub frames: Vec<AmrWbFrame>,
}

impl AmrWbPacket {
    /// Serializes in **RFC 4867 Section 4.4 Octet-Aligned** mode.
    pub fn to_octet_aligned(&self) -> Result<Vec<u8>, AudioCodecError> {
        let mut out = Vec::new();
        // CMR byte: 4-bit CMR | 4-bit reserved (0)
        out.push((self.cmr & 0x0F) << 4);

        // ToC entries: F (1) | FT (4) | Q (1) | 00 (2)
        for (idx, frame) in self.frames.iter().enumerate() {
            let expected = frame.mode.speech_bytes();
            if frame.data.len() != expected {
                return Err(AudioCodecError::InvalidFrameLength {
                    expected,
                    actual: frame.data.len(),
                });
            }
            let follow = u8::from(idx + 1 < self.frames.len());
            let toc = (follow << 7) | ((frame.mode as u8 & 0x0F) << 3) | (u8::from(frame.quality_ok) << 2);
            out.push(toc);
        }

        // Speech data bytes (with trailing unused bits masked to 0)
        for frame in &self.frames {
            let bits = frame.mode.speech_bits();
            if bits == 0 {
                continue;
            }
            out.extend_from_slice(&frame.data);
            let rem = bits % 8;
            if rem != 0 {
                let mask = !((1u8 << (8 - rem)) - 1);
                if let Some(last) = out.last_mut() {
                    *last &= mask;
                }
            }
        }

        Ok(out)
    }

    /// Parses an **RFC 4867 Section 4.4 Octet-Aligned** payload.
    pub fn parse_octet_aligned(buf: &[u8]) -> Result<Self, AudioCodecError> {
        if buf.len() < 2 {
            return Err(AudioCodecError::Truncated);
        }
        let cmr = buf[0] >> 4;
        let mut offset = 1usize;
        let mut tocs = Vec::new();

        loop {
            if offset >= buf.len() {
                return Err(AudioCodecError::Truncated);
            }
            let toc = buf[offset];
            offset += 1;
            let follow = (toc & 0x80) != 0;
            let ft = (toc >> 3) & 0x0F;
            let quality_ok = (toc & 0x04) != 0;
            tocs.push((AmrWbMode::from_ft(ft)?, quality_ok));
            if !follow {
                break;
            }
        }

        let mut frames = Vec::with_capacity(tocs.len());
        for (mode, quality_ok) in tocs {
            let need = mode.speech_bytes();
            if buf.len() - offset < need {
                return Err(AudioCodecError::Truncated);
            }
            let mut data = buf[offset..offset + need].to_vec();
            offset += need;
            let rem = mode.speech_bits() % 8;
            if rem != 0 {
                let mask = !((1u8 << (8 - rem)) - 1);
                if let Some(last) = data.last_mut() {
                    *last &= mask;
                }
            }
            frames.push(AmrWbFrame {
                mode,
                quality_ok,
                data,
            });
        }

        Ok(Self { cmr, frames })
    }

    /// Serializes in **RFC 4867 Section 4.3 Bandwidth-Efficient** mode (tightly bit-packed).
    pub fn to_bandwidth_efficient(&self) -> Result<Vec<u8>, AudioCodecError> {
        let mut bw = BitWriter::new();
        bw.write_bits(u32::from(self.cmr & 0x0F), 4);

        for (idx, frame) in self.frames.iter().enumerate() {
            let expected = frame.mode.speech_bytes();
            if frame.data.len() != expected {
                return Err(AudioCodecError::InvalidFrameLength {
                    expected,
                    actual: frame.data.len(),
                });
            }
            let follow = u32::from(idx + 1 < self.frames.len());
            bw.write_bits(follow, 1);
            bw.write_bits(u32::from(frame.mode as u8 & 0x0F), 4);
            bw.write_bits(u32::from(frame.quality_ok), 1);
        }

        for frame in &self.frames {
            bw.write_msb_slice(&frame.data, frame.mode.speech_bits());
        }

        Ok(bw.finish())
    }

    /// Parses an **RFC 4867 Section 4.3 Bandwidth-Efficient** payload.
    pub fn parse_bandwidth_efficient(buf: &[u8]) -> Result<Self, AudioCodecError> {
        let mut br = BitReader::new(buf);
        let cmr = br.read_bits(4)? as u8;
        let mut tocs = Vec::new();

        loop {
            let follow = br.read_bits(1)? != 0;
            let ft = br.read_bits(4)? as u8;
            let quality_ok = br.read_bits(1)? != 0;
            tocs.push((AmrWbMode::from_ft(ft)?, quality_ok));
            if !follow {
                break;
            }
        }

        let mut frames = Vec::with_capacity(tocs.len());
        for (mode, quality_ok) in tocs {
            let bits = mode.speech_bits();
            let data = br.read_msb_slice(bits)?;
            frames.push(AmrWbFrame {
                mode,
                quality_ok,
                data,
            });
        }

        Ok(Self { cmr, frames })
    }
}

// ============================================================================
// EVS (3GPP TS 26.445 Annex A)
// ============================================================================

/// EVS Compact format mode identified uniquely by payload byte size (3GPP TS 26.445 Table A.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvsCompactMode {
    /// EVS Primary SID (48 bits = 6 bytes).
    PrimarySid,
    /// EVS Primary 2.8 kbps Special / 5.9 kbps (7 bytes — 56 bits).
    Primary2_8,
    /// EVS Primary 7.2 kbps (144 bits = 18 bytes).
    Primary7_2,
    /// EVS Primary 8.0 kbps (160 bits = 20 bytes).
    Primary8_0,
    /// EVS Primary 9.6 kbps (192 bits = 24 bytes).
    Primary9_6,
    /// EVS Primary 13.2 kbps (264 bits = 33 bytes).
    Primary13_2,
    /// EVS Primary 16.4 kbps (328 bits = 41 bytes).
    Primary16_4,
    /// EVS Primary 24.4 kbps (488 bits = 61 bytes).
    Primary24_4,
    /// EVS Primary 32.0 kbps (640 bits = 80 bytes).
    Primary32_0,
    /// EVS Primary 48.0 kbps (960 bits = 120 bytes).
    Primary48_0,
    /// EVS Primary 64.0 kbps (1280 bits = 160 bytes).
    Primary64_0,
    /// EVS Primary 96.0 kbps (1920 bits = 240 bytes).
    Primary96_0,
    /// EVS Primary 128.0 kbps (2560 bits = 320 bytes).
    Primary128_0,
}

impl EvsCompactMode {
    /// Identifies the EVS compact mode from its exact RTP payload byte length.
    pub fn from_payload_len(len: usize) -> Result<Self, AudioCodecError> {
        match len {
            6 => Ok(Self::PrimarySid),
            7 => Ok(Self::Primary2_8),
            18 => Ok(Self::Primary7_2),
            20 => Ok(Self::Primary8_0),
            24 => Ok(Self::Primary9_6),
            33 => Ok(Self::Primary13_2),
            41 => Ok(Self::Primary16_4),
            61 => Ok(Self::Primary24_4),
            80 => Ok(Self::Primary32_0),
            120 => Ok(Self::Primary48_0),
            160 => Ok(Self::Primary64_0),
            240 => Ok(Self::Primary96_0),
            320 => Ok(Self::Primary128_0),
            other => Err(AudioCodecError::UnknownCompactSize(other)),
        }
    }

    /// Exact byte length of this compact EVS payload.
    pub const fn payload_len(self) -> usize {
        match self {
            Self::PrimarySid => 6,
            Self::Primary2_8 => 7,
            Self::Primary7_2 => 18,
            Self::Primary8_0 => 20,
            Self::Primary9_6 => 24,
            Self::Primary13_2 => 33,
            Self::Primary16_4 => 41,
            Self::Primary24_4 => 61,
            Self::Primary32_0 => 80,
            Self::Primary48_0 => 120,
            Self::Primary64_0 => 160,
            Self::Primary96_0 => 240,
            Self::Primary128_0 => 320,
        }
    }
}

/// EVS Header-Full ToC mode selection (`FT_msb` bit + 4-bit `FT` index, 3GPP TS 26.445 A.2.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvsMode {
    /// EVS Primary mode (`FT_msb = 0`, `ft = 0..=15`).
    Primary(u8),
    /// EVS AMR-WB Interoperable mode (`FT_msb = 1`, `ft = 0..=15`).
    AmrWbIo {
        /// AMR-WB IO 4-bit FT index.
        ft: u8,
        /// Frame quality bit `Q`.
        quality_ok: bool,
    },
}

impl EvsMode {
    /// Expected byte length for EVS Header-Full speech payload.
    pub fn speech_bytes(self) -> Result<usize, AudioCodecError> {
        match self {
            Self::Primary(ft) => match ft {
                0 => Ok(7),   // 2.8 kbps
                1 => Ok(18),  // 7.2 kbps
                2 => Ok(20),  // 8.0 kbps
                3 => Ok(24),  // 9.6 kbps
                4 => Ok(33),  // 13.2 kbps
                5 => Ok(41),  // 16.4 kbps
                6 => Ok(61),  // 24.4 kbps
                7 => Ok(80),  // 32.0 kbps
                8 => Ok(120), // 48.0 kbps
                9 => Ok(160), // 64.0 kbps
                10 => Ok(240), // 96.0 kbps
                11 => Ok(320), // 128.0 kbps
                12 => Ok(6),  // Primary SID (48 bits)
                14 => Ok(0),  // SPEECH_LOST
                15 => Ok(0),  // NO_DATA
                other => Err(AudioCodecError::InvalidMode(other)),
            },
            Self::AmrWbIo { ft, .. } => Ok(AmrWbMode::from_ft(ft)?.speech_bytes()),
        }
    }
}

/// Single ToC + speech frame entry in an EVS Header-Full packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvsTocEntry {
    /// EVS Primary or AMR-WB IO mode.
    pub mode: EvsMode,
    /// Speech payload bytes.
    pub data: Vec<u8>,
}

/// 3GPP TS 26.445 Annex A.2.2 EVS Header-Full RTP payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvsHeaderFullPacket {
    /// Optional 1-byte CMR (`H=1`, lower 7 bits = `T(3) | D(4)`).
    pub cmr: Option<u8>,
    /// One or more ToC + speech frames.
    pub frames: Vec<EvsTocEntry>,
}

impl EvsHeaderFullPacket {
    /// Serializes to 3GPP TS 26.445 Header-Full wire format.
    pub fn to_bytes(&self) -> Result<Vec<u8>, AudioCodecError> {
        let mut out = Vec::new();
        if let Some(cmr_val) = self.cmr {
            out.push(0x80 | (cmr_val & 0x7F));
        }
        for (idx, frame) in self.frames.iter().enumerate() {
            let expected = frame.mode.speech_bytes()?;
            if frame.data.len() != expected {
                return Err(AudioCodecError::InvalidFrameLength {
                    expected,
                    actual: frame.data.len(),
                });
            }
            let follow = u8::from(idx + 1 < self.frames.len());
            let toc = match frame.mode {
                EvsMode::Primary(ft) => (follow << 6) | (ft & 0x0F),
                EvsMode::AmrWbIo { ft, quality_ok } => {
                    (follow << 6) | 0x20 | (u8::from(quality_ok) << 4) | (ft & 0x0F)
                }
            };
            out.push(toc);
        }
        for frame in &self.frames {
            out.extend_from_slice(&frame.data);
        }
        Ok(out)
    }

    /// Parses a 3GPP TS 26.445 Header-Full RTP payload.
    pub fn parse(buf: &[u8]) -> Result<Self, AudioCodecError> {
        if buf.is_empty() {
            return Err(AudioCodecError::Truncated);
        }
        let mut off = 0usize;
        let cmr = if (buf[0] & 0x80) != 0 {
            off += 1;
            Some(buf[0] & 0x7F)
        } else {
            None
        };

        let mut modes = Vec::new();
        loop {
            if off >= buf.len() {
                return Err(AudioCodecError::Truncated);
            }
            let toc = buf[off];
            off += 1;
            if (toc & 0x80) != 0 {
                return Err(AudioCodecError::InvalidMode(toc));
            }
            let follow = (toc & 0x40) != 0;
            let is_amr_wb_io = (toc & 0x20) != 0;
            let q = (toc & 0x10) != 0;
            let ft = toc & 0x0F;
            let mode = if is_amr_wb_io {
                EvsMode::AmrWbIo { ft, quality_ok: q }
            } else {
                EvsMode::Primary(ft)
            };
            modes.push(mode);
            if !follow {
                break;
            }
        }

        let mut frames = Vec::with_capacity(modes.len());
        for mode in modes {
            let need = mode.speech_bytes()?;
            if buf.len() - off < need {
                return Err(AudioCodecError::Truncated);
            }
            frames.push(EvsTocEntry {
                mode,
                data: buf[off..off + need].to_vec(),
            });
            off += need;
        }

        Ok(Self { cmr, frames })
    }
}

// ============================================================================
// RFC 4733 DTMF telephone-event
// ============================================================================

/// RFC 4733 Section 2.3 DTMF `telephone-event` 4-byte RTP payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DtmfEvent {
    /// Event code (`0..=9` digits, `10` = `*`, `11` = `#`, `12..=15` = `A..=D`, `16` = Flash).
    pub event: u8,
    /// End-of-event bit (`E`).
    pub end: bool,
    /// Power level in `-dBm0` (`0..=63`, where 0 is loudest and 63 is quietest).
    pub volume: u8,
    /// Event duration in RTP timestamp units.
    pub duration: u16,
}

impl DtmfEvent {
    /// Serializes this DTMF event to its 4-byte RFC 4733 wire representation.
    pub fn to_bytes(self) -> Result<[u8; 4], AudioCodecError> {
        if self.volume > 63 {
            return Err(AudioCodecError::InvalidDtmf("volume must be 0..=63"));
        }
        let b1 = (u8::from(self.end) << 7) | (self.volume & 0x3F);
        let dur = self.duration.to_be_bytes();
        Ok([self.event, b1, dur[0], dur[1]])
    }

    /// Parses a 4-byte RFC 4733 `telephone-event` payload.
    pub fn parse(buf: &[u8]) -> Result<Self, AudioCodecError> {
        if buf.len() < 4 {
            return Err(AudioCodecError::Truncated);
        }
        let event = buf[0];
        let end = (buf[1] & 0x80) != 0;
        let volume = buf[1] & 0x3F;
        let duration = u16::from_be_bytes([buf[2], buf[3]]);
        Ok(Self {
            event,
            end,
            volume,
            duration,
        })
    }

    /// Maps an ASCII keypad character (`'0'..='9'`, `'*'`, `'#'`, `'A'..='D'`) to its RFC 4733 code.
    pub fn from_char(ch: char, volume: u8, duration: u16, end: bool) -> Result<Self, AudioCodecError> {
        let code = match ch {
            '0'..='9' => (ch as u8) - b'0',
            '*' => 10,
            '#' => 11,
            'A' | 'a' => 12,
            'B' | 'b' => 13,
            'C' | 'c' => 14,
            'D' | 'd' => 15,
            _ => return Err(AudioCodecError::InvalidDtmf("unsupported DTMF digit")),
        };
        if volume > 63 {
            return Err(AudioCodecError::InvalidDtmf("volume must be 0..=63"));
        }
        Ok(Self {
            event: code,
            end,
            volume,
            duration,
        })
    }
}

/// Generates a sequence of RFC 4733 DTMF RTP payloads for a digit press, including
/// the RFC 4733 Section 2.5.1.4 triple-retransmitted end-of-event packet.
#[derive(Debug, Clone)]
pub struct DtmfGenerator {
    clock_rate_hz: u32,
    frame_duration_ms: u32,
}

impl DtmfGenerator {
    /// Creates a DTMF packet sequence generator for the given RTP clock rate and packetization interval.
    pub fn new(clock_rate_hz: u32, frame_duration_ms: u32) -> Self {
        Self {
            clock_rate_hz,
            frame_duration_ms: frame_duration_ms.max(1),
        }
    }

    /// Builds the ordered list of `(marker, DtmfEvent)` tuples for a digit of `total_duration_ms`.
    pub fn generate_digit(
        &self,
        digit: char,
        volume: u8,
        total_duration_ms: u32,
    ) -> Result<Vec<(bool, DtmfEvent)>, AudioCodecError> {
        let step_ticks = ((self.clock_rate_hz * self.frame_duration_ms) / 1000).max(1);
        let frames = total_duration_ms.div_ceil(self.frame_duration_ms).max(1);
        let mut out = Vec::with_capacity((frames + 2) as usize);

        for i in 1..frames {
            let dur = (i * step_ticks).min(u32::from(u16::MAX)) as u16;
            let ev = DtmfEvent::from_char(digit, volume, dur, false)?;
            out.push((i == 1, ev));
        }

        let final_dur = (frames * step_ticks).min(u32::from(u16::MAX)) as u16;
        let end_ev = DtmfEvent::from_char(digit, volume, final_dur, true)?;
        // RFC 4733 Section 2.5.1.4: retransmit end packet 3 times for reliability
        for r in 0..3 {
            out.push((frames == 1 && r == 0, end_ev));
        }

        Ok(out)
    }
}

// ============================================================================
// Internal MSB-first BitWriter / BitReader for AMR-WB Bandwidth-Efficient Mode
// ============================================================================

struct BitWriter {
    bytes: Vec<u8>,
    cur: u8,
    bits_used: u8,
}

impl BitWriter {
    fn new() -> Self {
        Self {
            bytes: Vec::new(),
            cur: 0,
            bits_used: 0,
        }
    }

    fn write_bits(&mut self, value: u32, count: usize) {
        for shift in (0..count).rev() {
            let bit = ((value >> shift) & 1) as u8;
            self.cur = (self.cur << 1) | bit;
            self.bits_used += 1;
            if self.bits_used == 8 {
                self.bytes.push(self.cur);
                self.cur = 0;
                self.bits_used = 0;
            }
        }
    }

    fn write_msb_slice(&mut self, data: &[u8], total_bits: usize) {
        let mut remaining = total_bits;
        for &byte in data {
            if remaining == 0 {
                break;
            }
            let take = remaining.min(8);
            let shifted = u32::from(byte >> (8 - take));
            self.write_bits(shifted, take);
            remaining -= take;
        }
    }

    fn finish(mut self) -> Vec<u8> {
        if self.bits_used > 0 {
            self.cur <<= 8 - self.bits_used;
            self.bytes.push(self.cur);
        }
        self.bytes
    }
}

struct BitReader<'a> {
    data: &'a [u8],
    bit_pos: usize,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, bit_pos: 0 }
    }

    fn read_bits(&mut self, count: usize) -> Result<u32, AudioCodecError> {
        if self.bit_pos + count > self.data.len() * 8 {
            return Err(AudioCodecError::Truncated);
        }
        let mut val = 0u32;
        for _ in 0..count {
            let byte_idx = self.bit_pos / 8;
            let bit_in_byte = 7 - (self.bit_pos % 8);
            let bit = (self.data[byte_idx] >> bit_in_byte) & 1;
            val = (val << 1) | u32::from(bit);
            self.bit_pos += 1;
        }
        Ok(val)
    }

    fn read_msb_slice(&mut self, total_bits: usize) -> Result<Vec<u8>, AudioCodecError> {
        let byte_len = total_bits.div_ceil(8);
        let mut out = Vec::with_capacity(byte_len);
        let mut remaining = total_bits;
        while remaining > 0 {
            let take = remaining.min(8);
            let bits = self.read_bits(take)? as u8;
            out.push(bits << (8 - take));
            remaining -= take;
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_amr_wb_octet_aligned_and_bandwidth_efficient_roundtrip() {
        let mut f1_data = vec![0xA5u8; AmrWbMode::Mode2.speech_bytes()]; // 253 bits -> last 3 bits masked
        *f1_data.last_mut().unwrap() &= 0xF8;
        let f2_data = vec![0x3Cu8; AmrWbMode::Sid.speech_bytes()]; // 40 bits

        let pkt = AmrWbPacket {
            cmr: 8,
            frames: vec![
                AmrWbFrame {
                    mode: AmrWbMode::Mode2,
                    quality_ok: true,
                    data: f1_data,
                },
                AmrWbFrame {
                    mode: AmrWbMode::Sid,
                    quality_ok: false,
                    data: f2_data,
                },
            ],
        };

        let oa = pkt.to_octet_aligned().expect("octet-aligned encode");
        assert_eq!(oa.len(), 1 + 2 + 32 + 5);
        assert_eq!(AmrWbPacket::parse_octet_aligned(&oa).expect("oa decode"), pkt);

        let be = pkt.to_bandwidth_efficient().expect("be encode");
        // 4 + 6 + 6 + 253 + 40 = 309 bits -> 39 bytes (vs 40 bytes octet-aligned)
        assert_eq!(be.len(), 39);
        assert_eq!(AmrWbPacket::parse_bandwidth_efficient(&be).expect("be decode"), pkt);
    }

    #[test]
    fn test_evs_compact_and_header_full() {
        assert_eq!(EvsCompactMode::from_payload_len(33), Ok(EvsCompactMode::Primary13_2));
        assert_eq!(EvsCompactMode::Primary24_4.payload_len(), 61);
        assert!(EvsCompactMode::from_payload_len(19).is_err());

        let hf = EvsHeaderFullPacket {
            cmr: Some(0x14),
            frames: vec![
                EvsTocEntry {
                    mode: EvsMode::Primary(4), // 13.2 kbps -> 33 bytes
                    data: vec![0x55; 33],
                },
                EvsTocEntry {
                    mode: EvsMode::AmrWbIo {
                        ft: 2,
                        quality_ok: true,
                    }, // 12.65 kbps -> 32 bytes
                    data: vec![0xAA; 32],
                },
            ],
        };
        let wire = hf.to_bytes().expect("evs hf encode");
        assert_eq!(wire.len(), 1 + 2 + 33 + 32);
        assert_eq!(EvsHeaderFullPacket::parse(&wire).expect("evs hf decode"), hf);
    }

    #[test]
    fn test_rfc4733_dtmf_roundtrip_and_generator() {
        let ev = DtmfEvent::from_char('#', 10, 1280, true).expect("dtmf");
        assert_eq!(ev.event, 11);
        let wire = ev.to_bytes().expect("dtmf encode");
        assert_eq!(DtmfEvent::parse(&wire).expect("dtmf decode"), ev);

        let gen = DtmfGenerator::new(16_000, 20);
        let seq = gen.generate_digit('5', 8, 80).expect("gen");
        // 3 intermediate packets (20ms, 40ms, 60ms) + 3 redundant end packets (80ms) = 6 packets
        assert_eq!(seq.len(), 6);
        assert!(seq[0].0); // marker on first packet
        assert!(!seq[0].1.end);
        assert!(seq[3].1.end && seq[4].1.end && seq[5].1.end);
        assert_eq!(seq[5].1.duration, 1280);
    }
}
