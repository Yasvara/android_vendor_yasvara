// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Zero-allocation single-pass validator for custom system UI sound effects
//! (wake, sleep, lock, unlock, charging, tick).
//!
//! Enforces strict memory and playback ceilings (`<= 512 KiB`, `<= 3000 ms`,
//! 1-2 channels, 8-192 kHz) for RIFF WAV (PCM/IEEE float) and Ogg Vorbis.

/// Hard ceiling for any single custom system sound effect file (512 KiB).
pub const MAX_AUDIO_BYTES: usize = 512 * 1024;
/// Hard ceiling for playback duration (3.0 seconds) so UI effects never linger.
pub const MAX_AUDIO_DURATION_MS: u32 = 3_000;
/// Supported sample rate range (Hz).
pub const MIN_SAMPLE_RATE: u32 = 8_000;
pub const MAX_SAMPLE_RATE: u32 = 192_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AudioFormat {
    Wav,
    OggVorbis,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AudioReport {
    pub format: AudioFormat,
    pub sample_rate: u32,
    pub channels: u16,
    pub duration_ms: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AudioError {
    Empty,
    TooLarge,
    UnsupportedFormat,
    Truncated,
    InvalidHeader,
    UnsupportedChannels,
    UnsupportedSampleRate,
    DurationTooLong,
}

#[inline]
fn read_u16_le(b: &[u8], off: usize) -> Option<u16> {
    let s = b.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

#[inline]
fn read_u32_le(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

#[inline]
fn read_u64_le(b: &[u8], off: usize) -> Option<u64> {
    let s = b.get(off..off.checked_add(8)?)?;
    Some(u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]))
}

/// Validates a custom sound effect buffer (WAV or Ogg Vorbis) in a single bounded pass.
pub fn validate_audio_clip(bytes: &[u8]) -> Result<AudioReport, AudioError> {
    if bytes.is_empty() {
        return Err(AudioError::Empty);
    }
    if bytes.len() > MAX_AUDIO_BYTES {
        return Err(AudioError::TooLarge);
    }
    if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WAVE" {
        return validate_wav(bytes);
    }
    if bytes.len() >= 27 && &bytes[0..4] == b"OggS" {
        return validate_ogg_vorbis(bytes);
    }
    Err(AudioError::UnsupportedFormat)
}

fn validate_wav(bytes: &[u8]) -> Result<AudioReport, AudioError> {
    let mut off: usize = 12;
    let mut fmt_channels: Option<u16> = None;
    let mut fmt_sample_rate: Option<u32> = None;
    let mut fmt_byte_rate: Option<u32> = None;
    let mut data_len: Option<u32> = None;

    // Bounded chunk walk (max 64 chunks to prevent adversarial padding).
    let mut chunks = 0u32;
    while off + 8 <= bytes.len() && chunks < 64 {
        chunks += 1;
        let id = &bytes[off..off + 4];
        let size = read_u32_le(bytes, off + 4).ok_or(AudioError::Truncated)? as usize;
        let body = off + 8;
        let end = body.checked_add(size).ok_or(AudioError::Truncated)?;
        if end > bytes.len() {
            return Err(AudioError::Truncated);
        }

        if id == b"fmt " {
            if size < 16 {
                return Err(AudioError::InvalidHeader);
            }
            let audio_fmt = read_u16_le(bytes, body).ok_or(AudioError::Truncated)?;
            // 1 = PCM, 3 = IEEE float
            if audio_fmt != 1 && audio_fmt != 3 {
                return Err(AudioError::UnsupportedFormat);
            }
            let channels = read_u16_le(bytes, body + 2).ok_or(AudioError::Truncated)?;
            let sample_rate = read_u32_le(bytes, body + 4).ok_or(AudioError::Truncated)?;
            let byte_rate = read_u32_le(bytes, body + 8).ok_or(AudioError::Truncated)?;
            let bits = read_u16_le(bytes, body + 14).ok_or(AudioError::Truncated)?;
            if !(1..=2).contains(&channels) {
                return Err(AudioError::UnsupportedChannels);
            }
            if !(MIN_SAMPLE_RATE..=MAX_SAMPLE_RATE).contains(&sample_rate) {
                return Err(AudioError::UnsupportedSampleRate);
            }
            if !matches!(bits, 8 | 16 | 24 | 32) || byte_rate == 0 {
                return Err(AudioError::InvalidHeader);
            }
            let expected_br = (sample_rate as u64) * (channels as u64) * ((bits / 8) as u64);
            if expected_br != byte_rate as u64 {
                return Err(AudioError::InvalidHeader);
            }
            fmt_channels = Some(channels);
            fmt_sample_rate = Some(sample_rate);
            fmt_byte_rate = Some(byte_rate);
        } else if id == b"data" {
            data_len = Some(size as u32);
        }

        // RIFF chunks are 2-byte aligned.
        off = end.checked_add(size & 1).ok_or(AudioError::Truncated)?;
    }

    let (channels, sample_rate, byte_rate, data_bytes) =
        match (fmt_channels, fmt_sample_rate, fmt_byte_rate, data_len) {
            (Some(c), Some(sr), Some(br), Some(dl)) if dl > 0 => (c, sr, br, dl),
            _ => return Err(AudioError::InvalidHeader),
        };

    let duration_ms_u64 = ((data_bytes as u64) * 1000) / (byte_rate as u64);
    if duration_ms_u64 > MAX_AUDIO_DURATION_MS as u64 {
        return Err(AudioError::DurationTooLong);
    }
    Ok(AudioReport {
        format: AudioFormat::Wav,
        sample_rate,
        channels,
        duration_ms: duration_ms_u64 as u32,
    })
}

fn validate_ogg_vorbis(bytes: &[u8]) -> Result<AudioReport, AudioError> {
    let mut off: usize = 0;
    let mut pages = 0u32;
    let mut channels: Option<u16> = None;
    let mut sample_rate: Option<u32> = None;
    let mut max_granule: u64 = 0;

    // Walk OggS pages in a single linear pass (bounded by MAX_AUDIO_BYTES / 27).
    while off + 27 <= bytes.len() && pages < 4096 {
        if &bytes[off..off + 4] != b"OggS" {
            return Err(AudioError::InvalidHeader);
        }
        let version = bytes[off + 4];
        if version != 0 {
            return Err(AudioError::InvalidHeader);
        }
        let header_type = bytes[off + 5];
        let granule = read_u64_le(bytes, off + 6).ok_or(AudioError::Truncated)?;
        let seg_count = bytes[off + 26] as usize;
        let seg_table_end = off + 27 + seg_count;
        if seg_table_end > bytes.len() {
            return Err(AudioError::Truncated);
        }

        let mut payload_len: usize = 0;
        for &seg in &bytes[off + 27..seg_table_end] {
            payload_len += seg as usize;
        }
        let payload_end = seg_table_end.checked_add(payload_len).ok_or(AudioError::Truncated)?;
        if payload_end > bytes.len() {
            return Err(AudioError::Truncated);
        }
        let payload = &bytes[seg_table_end..payload_end];

        if pages == 0 {
            // First page must be BOS (0x02) carrying the 30-byte Vorbis identification header.
            if (header_type & 0x02) == 0 || payload.len() < 30 {
                return Err(AudioError::InvalidHeader);
            }
            if &payload[0..7] != b"\x01vorbis" {
                return Err(AudioError::UnsupportedFormat);
            }
            let vorbis_version = read_u32_le(payload, 7).ok_or(AudioError::InvalidHeader)?;
            if vorbis_version != 0 {
                return Err(AudioError::InvalidHeader);
            }
            let ch = payload[11] as u16;
            let sr = read_u32_le(payload, 12).ok_or(AudioError::InvalidHeader)?;
            if !(1..=2).contains(&ch) {
                return Err(AudioError::UnsupportedChannels);
            }
            if !(MIN_SAMPLE_RATE..=MAX_SAMPLE_RATE).contains(&sr) {
                return Err(AudioError::UnsupportedSampleRate);
            }
            channels = Some(ch);
            sample_rate = Some(sr);
        }

        // Ignore -1 (u64::MAX) "no packet finishes on this page" marker.
        if granule != u64::MAX && granule > max_granule {
            max_granule = granule;
        }

        off = payload_end;
        pages += 1;
    }

    let (channels, sample_rate) = match (channels, sample_rate) {
        (Some(c), Some(sr)) => (c, sr),
        _ => return Err(AudioError::InvalidHeader),
    };

    let duration_ms_u64 = if max_granule > 0 {
        (max_granule.saturating_mul(1000)) / (sample_rate as u64)
    } else {
        0
    };
    if duration_ms_u64 > MAX_AUDIO_DURATION_MS as u64 {
        return Err(AudioError::DurationTooLong);
    }

    Ok(AudioReport {
        format: AudioFormat::OggVorbis,
        sample_rate,
        channels,
        duration_ms: duration_ms_u64 as u32,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_wav(sample_rate: u32, channels: u16, bits: u16, data_bytes: usize) -> Vec<u8> {
        let byte_rate = sample_rate * (channels as u32) * ((bits / 8) as u32);
        let block_align = channels * (bits / 8);
        let riff_size = (36 + data_bytes) as u32;
        let mut out = Vec::with_capacity(44 + data_bytes);
        out.extend_from_slice(b"RIFF");
        out.extend_from_slice(&riff_size.to_le_bytes());
        out.extend_from_slice(b"WAVE");
        out.extend_from_slice(b"fmt ");
        out.extend_from_slice(&16u32.to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes()); // PCM
        out.extend_from_slice(&channels.to_le_bytes());
        out.extend_from_slice(&sample_rate.to_le_bytes());
        out.extend_from_slice(&byte_rate.to_le_bytes());
        out.extend_from_slice(&block_align.to_le_bytes());
        out.extend_from_slice(&bits.to_le_bytes());
        out.extend_from_slice(b"data");
        out.extend_from_slice(&(data_bytes as u32).to_le_bytes());
        out.resize(out.len() + data_bytes, 0);
        out
    }

    fn make_ogg_vorbis(sample_rate: u32, channels: u8, granule: u64) -> Vec<u8> {
        let mut out = Vec::new();
        // Page 0: BOS with Vorbis ID header (30 bytes).
        out.extend_from_slice(b"OggS");
        out.push(0); // version
        out.push(0x02); // BOS
        out.extend_from_slice(&0u64.to_le_bytes()); // granule
        out.extend_from_slice(&1u32.to_le_bytes()); // serial
        out.extend_from_slice(&0u32.to_le_bytes()); // seq
        out.extend_from_slice(&0u32.to_le_bytes()); // crc
        out.push(1); // 1 segment
        out.push(30); // 30 bytes
        out.extend_from_slice(b"\x01vorbis");
        out.extend_from_slice(&0u32.to_le_bytes()); // vorbis version 0
        out.push(channels);
        out.extend_from_slice(&sample_rate.to_le_bytes());
        out.extend_from_slice(&[0u8; 14]); // bitrates + blocksize + framing

        // Page 1: EOS with target granule position.
        out.extend_from_slice(b"OggS");
        out.push(0);
        out.push(0x04); // EOS
        out.extend_from_slice(&granule.to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.push(1);
        out.push(4);
        out.extend_from_slice(&[1, 2, 3, 4]);
        out
    }

    #[test]
    fn valid_wav_passes() {
        // 48 kHz, mono, 16-bit, 0.25s = 24,000 bytes
        let wav = make_wav(48_000, 1, 16, 24_000);
        let rep = validate_audio_clip(&wav).expect("valid wav");
        assert_eq!(rep.format, AudioFormat::Wav);
        assert_eq!(rep.sample_rate, 48_000);
        assert_eq!(rep.channels, 1);
        assert_eq!(rep.duration_ms, 250);
    }

    #[test]
    fn too_long_wav_rejected() {
        // 8 kHz, mono, 8-bit, 4.0s = 32,000 bytes (small file, > 3s duration!)
        let wav = make_wav(8_000, 1, 8, 32_000);
        assert_eq!(validate_audio_clip(&wav), Err(AudioError::DurationTooLong));
    }

    #[test]
    fn valid_ogg_vorbis_passes() {
        // 48 kHz, stereo, 0.5s = 24,000 samples
        let ogg = make_ogg_vorbis(48_000, 2, 24_000);
        let rep = validate_audio_clip(&ogg).expect("valid ogg");
        assert_eq!(rep.format, AudioFormat::OggVorbis);
        assert_eq!(rep.sample_rate, 48_000);
        assert_eq!(rep.channels, 2);
        assert_eq!(rep.duration_ms, 500);
    }

    #[test]
    fn too_long_ogg_rejected() {
        let ogg = make_ogg_vorbis(48_000, 1, 48_000 * 4);
        assert_eq!(validate_audio_clip(&ogg), Err(AudioError::DurationTooLong));
    }

    #[test]
    fn garbage_and_oversized_rejected() {
        assert_eq!(validate_audio_clip(b""), Err(AudioError::Empty));
        assert_eq!(validate_audio_clip(b"not audio"), Err(AudioError::UnsupportedFormat));
        let big = vec![0u8; MAX_AUDIO_BYTES + 1];
        assert_eq!(validate_audio_clip(&big), Err(AudioError::TooLarge));
    }
}
