// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Single-source-of-truth Codec2 video codec catalog, normalizer, and overlap policy.
//!
//! Maps every Qualcomm (`c2.qti.*` / `OMX.qcom.video.*`) and Yasvara (`c2.yasvara.*`)
//! video/image codec declared in `/vendor/etc/media_codecs_tuna_v0.xml` using compile-time
//! Castagnoli CRC-32C hashes paired with AArch64 NEON byte equality.
//!
//! Security & compatibility invariants:
//! - DRM / Widevine secure codecs (`*.secure`) and Dolby Vision (`c2.qti.dv.*`) are NEVER filtered.
//! - Hardware encoders, low-latency variants, HEVC, VP9, and AV1 decoders are NEVER filtered.
//! - Only the non-secure primary H.264 decoder (`c2.qti.avc.decoder` / `omx.qcom.video.decoder.avc`)
//!   overlaps with `vendor.yasvara.media.c2video-service` (`c2.yasvara.avc.decoder`, rank 1), and
//!   even that overlap is filtered ONLY when `POLICY_FLAG_FILTER_YASVARA_OVERLAP` is explicitly
//!   requested (default off so explicit-name callers and CTS continue to pass unmodified).

use crate::neon::{
    bytes_eq_neon, crc32c_const, crc32c_hw, ends_with_neon, normalize_codec_ascii_neon,
    starts_with_neon,
};

/// Maximum accepted Codec2 component name length (bytes, excluding NUL).
pub const MAX_CODEC_NAME_LEN: usize = 128;

/// Policy flag: filter out primary non-secure AVC decoder (`c2.qti.avc.decoder` and its OMX alias)
/// because `vendor.yasvara.media.c2video-service` already serves `c2.yasvara.avc.decoder` at rank 1.
pub const POLICY_FLAG_FILTER_YASVARA_OVERLAP: u32 = 1 << 0;

/// Codec classification flags returned in [`C2VideoCodecDecision::flags`].
pub const CODEC_FLAG_SECURE: u8 = 1 << 0;
pub const CODEC_FLAG_LOW_LATENCY: u8 = 1 << 1;
pub const CODEC_FLAG_DOLBY_VISION: u8 = 1 << 2;
pub const CODEC_FLAG_ENCODER: u8 = 1 << 3;
pub const CODEC_FLAG_OVERLAPS_YASVARA: u8 = 1 << 4;

/// Action returned by [`classify_codec`].
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum C2PolicyAction {
    /// Forward request to the underlying `libqcodec2_core.so` component store.
    Allow = 0,
    /// Filtered out by policy (e.g. owned by `vendor.yasvara.media.c2video-service`).
    RejectFiltered = 1,
    /// Malformed, empty, oversized, or non-printable component name.
    RejectInvalid = 2,
}

/// Logical family of a Codec2 video component.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum C2CodecKind {
    Unknown = 0,
    AvcDecoderPrimary = 1,
    AvcDecoderVariant = 2,
    HevcDecoder = 3,
    Vp9Decoder = 4,
    Av1Decoder = 5,
    DolbyVisionDecoder = 6,
    VideoEncoder = 7,
    ImageEncoder = 8,
    YasvaraNative = 9,
}

/// Flat `#[repr(C)]` POD decision passed across the Rust/C++ boundary.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct C2VideoCodecDecision {
    pub action: u8,
    pub kind: u8,
    pub flags: u8,
    pub _reserved: u8,
    pub name_crc32c: u32,
    pub normalized_len: u32,
    pub _pad: u32,
}

impl C2VideoCodecDecision {
    #[inline]
    pub const fn invalid() -> Self {
        Self {
            action: C2PolicyAction::RejectInvalid as u8,
            kind: C2CodecKind::Unknown as u8,
            flags: 0,
            _reserved: 0,
            name_crc32c: 0,
            normalized_len: 0,
            _pad: 0,
        }
    }
}

struct KnownCodecEntry {
    crc32c: u32,
    name_lower: &'static [u8],
    kind: C2CodecKind,
    flags: u8,
}

const fn entry(name_lower: &'static [u8], kind: C2CodecKind, flags: u8) -> KnownCodecEntry {
    KnownCodecEntry {
        crc32c: crc32c_const(name_lower),
        name_lower,
        kind,
        flags,
    }
}

/// Complete SM8735 (`media_codecs_tuna_v0.xml`) video/image codec table (lowercase canonical).
const KNOWN_CODECS: &[KnownCodecEntry] = &[
    // Yasvara native V4L2 AVC decoder (served by vendor.yasvara.media.c2video-service)
    entry(
        b"c2.yasvara.avc.decoder",
        C2CodecKind::YasvaraNative,
        CODEC_FLAG_OVERLAPS_YASVARA,
    ),
    // QTI AVC decoders
    entry(
        b"c2.qti.avc.decoder",
        C2CodecKind::AvcDecoderPrimary,
        CODEC_FLAG_OVERLAPS_YASVARA,
    ),
    entry(
        b"omx.qcom.video.decoder.avc",
        C2CodecKind::AvcDecoderPrimary,
        CODEC_FLAG_OVERLAPS_YASVARA,
    ),
    entry(
        b"c2.qti.avc.decoder.low_latency",
        C2CodecKind::AvcDecoderVariant,
        CODEC_FLAG_LOW_LATENCY,
    ),
    entry(
        b"omx.qcom.video.decoder.avc.low_latency",
        C2CodecKind::AvcDecoderVariant,
        CODEC_FLAG_LOW_LATENCY,
    ),
    entry(
        b"c2.qti.avc.decoder.secure",
        C2CodecKind::AvcDecoderVariant,
        CODEC_FLAG_SECURE,
    ),
    entry(
        b"omx.qcom.video.decoder.avc.secure",
        C2CodecKind::AvcDecoderVariant,
        CODEC_FLAG_SECURE,
    ),
    // QTI Dolby Vision decoders (NEVER filtered)
    entry(
        b"c2.qti.dv.decoder",
        C2CodecKind::DolbyVisionDecoder,
        CODEC_FLAG_DOLBY_VISION,
    ),
    entry(
        b"c2.qti.dv.decoder.secure",
        C2CodecKind::DolbyVisionDecoder,
        CODEC_FLAG_DOLBY_VISION | CODEC_FLAG_SECURE,
    ),
    // QTI HEVC decoders
    entry(b"c2.qti.hevc.decoder", C2CodecKind::HevcDecoder, 0),
    entry(b"omx.qcom.video.decoder.hevc", C2CodecKind::HevcDecoder, 0),
    entry(
        b"c2.qti.hevc.decoder.low_latency",
        C2CodecKind::HevcDecoder,
        CODEC_FLAG_LOW_LATENCY,
    ),
    entry(
        b"omx.qcom.video.decoder.hevc.low_latency",
        C2CodecKind::HevcDecoder,
        CODEC_FLAG_LOW_LATENCY,
    ),
    entry(
        b"c2.qti.hevc.decoder.secure",
        C2CodecKind::HevcDecoder,
        CODEC_FLAG_SECURE,
    ),
    entry(
        b"omx.qcom.video.decoder.hevc.secure",
        C2CodecKind::HevcDecoder,
        CODEC_FLAG_SECURE,
    ),
    // QTI VP9 decoders
    entry(b"c2.qti.vp9.decoder", C2CodecKind::Vp9Decoder, 0),
    entry(b"omx.qcom.video.decoder.vp9", C2CodecKind::Vp9Decoder, 0),
    entry(
        b"c2.qti.vp9.decoder.low_latency",
        C2CodecKind::Vp9Decoder,
        CODEC_FLAG_LOW_LATENCY,
    ),
    entry(
        b"omx.qcom.video.decoder.vp9.low_latency",
        C2CodecKind::Vp9Decoder,
        CODEC_FLAG_LOW_LATENCY,
    ),
    entry(
        b"c2.qti.vp9.decoder.secure",
        C2CodecKind::Vp9Decoder,
        CODEC_FLAG_SECURE,
    ),
    entry(
        b"omx.qcom.video.decoder.vp9.secure",
        C2CodecKind::Vp9Decoder,
        CODEC_FLAG_SECURE,
    ),
    // QTI AV1 decoders
    entry(b"c2.qti.av1.decoder", C2CodecKind::Av1Decoder, 0),
    entry(
        b"c2.qti.av1.decoder.low_latency",
        C2CodecKind::Av1Decoder,
        CODEC_FLAG_LOW_LATENCY,
    ),
    entry(
        b"c2.qti.av1.decoder.secure",
        C2CodecKind::Av1Decoder,
        CODEC_FLAG_SECURE,
    ),
    // QTI video & HEIC hardware encoders
    entry(
        b"c2.qti.avc.encoder",
        C2CodecKind::VideoEncoder,
        CODEC_FLAG_ENCODER,
    ),
    entry(
        b"omx.qcom.video.encoder.avc",
        C2CodecKind::VideoEncoder,
        CODEC_FLAG_ENCODER,
    ),
    entry(
        b"c2.qti.hevc.encoder",
        C2CodecKind::VideoEncoder,
        CODEC_FLAG_ENCODER,
    ),
    entry(
        b"omx.qcom.video.encoder.hevc",
        C2CodecKind::VideoEncoder,
        CODEC_FLAG_ENCODER,
    ),
    entry(
        b"c2.qti.hevc.encoder.hdr",
        C2CodecKind::VideoEncoder,
        CODEC_FLAG_ENCODER,
    ),
    entry(
        b"c2.qti.hevc.encoder.cq",
        C2CodecKind::VideoEncoder,
        CODEC_FLAG_ENCODER,
    ),
    entry(
        b"omx.qcom.video.encoder.hevc.cq",
        C2CodecKind::VideoEncoder,
        CODEC_FLAG_ENCODER,
    ),
    entry(
        b"c2.qti.heic.encoder",
        C2CodecKind::ImageEncoder,
        CODEC_FLAG_ENCODER,
    ),
    entry(
        b"omx.qcom.video.encoder.heic",
        C2CodecKind::ImageEncoder,
        CODEC_FLAG_ENCODER,
    ),
];

/// Classifies a Codec2 component name and computes the store dispatch policy decision.
///
/// Zero heap allocation; single-pass NEON ASCII validation + lowercasing + HW CRC-32C lookup.
#[inline]
pub fn classify_codec(raw_name: &[u8], policy_flags: u32) -> C2VideoCodecDecision {
    let mut norm = [0u8; MAX_CODEC_NAME_LEN];
    let Some(norm_len) = normalize_codec_ascii_neon(raw_name, &mut norm) else {
        return C2VideoCodecDecision::invalid();
    };
    let lower = &norm[..norm_len];
    let hash = crc32c_hw(lower, 0);
    let filter_overlap = (policy_flags & POLICY_FLAG_FILTER_YASVARA_OVERLAP) != 0;

    for item in KNOWN_CODECS {
        if item.crc32c == hash && bytes_eq_neon(item.name_lower, lower) {
            let action = match item.kind {
                // Requests for `c2.yasvara.*` belong exclusively to `IComponentStore/yasvara_video`.
                C2CodecKind::YasvaraNative => C2PolicyAction::RejectFiltered,
                // Only filter non-secure primary QTI AVC when explicitly opted in.
                C2CodecKind::AvcDecoderPrimary if filter_overlap => C2PolicyAction::RejectFiltered,
                _ => C2PolicyAction::Allow,
            };
            return C2VideoCodecDecision {
                action: action as u8,
                kind: item.kind as u8,
                flags: item.flags,
                _reserved: 0,
                name_crc32c: hash,
                normalized_len: norm_len as u32,
                _pad: 0,
            };
        }
    }

    // Dynamic classification for any future / unknown component names:
    // - Reject `c2.yasvara.*` quickly on QTI store (it will never exist in libqcodec2_core.so).
    // - Pass everything else straight through to libqcodec2_core.so untouched!
    if starts_with_neon(lower, b"c2.yasvara.") {
        return C2VideoCodecDecision {
            action: C2PolicyAction::RejectFiltered as u8,
            kind: C2CodecKind::YasvaraNative as u8,
            flags: CODEC_FLAG_OVERLAPS_YASVARA,
            _reserved: 0,
            name_crc32c: hash,
            normalized_len: norm_len as u32,
            _pad: 0,
        };
    }

    let mut flags = 0u8;
    if ends_with_neon(lower, b".secure") {
        flags |= CODEC_FLAG_SECURE;
    }
    if ends_with_neon(lower, b".low_latency") {
        flags |= CODEC_FLAG_LOW_LATENCY;
    }
    if starts_with_neon(lower, b"c2.qti.dv.") {
        flags |= CODEC_FLAG_DOLBY_VISION;
    }
    if ends_with_neon(lower, b".encoder") {
        flags |= CODEC_FLAG_ENCODER;
    }

    C2VideoCodecDecision {
        action: C2PolicyAction::Allow as u8,
        kind: C2CodecKind::Unknown as u8,
        flags,
        _reserved: 0,
        name_crc32c: hash,
        normalized_len: norm_len as u32,
        _pad: 0,
    }
}

/// Parses a boolean Android system property string (e.g. `persist.vendor.c2video.filter_avc`).
///
/// Accepts `"1"`, `"true"`, `"yes"`, `"on"` (case-insensitive, trimmed of ASCII whitespace).
/// All other values (including empty) return `false`.
pub fn parse_bool_prop(raw: &[u8]) -> bool {
    let trimmed = trim_ascii_ws(raw);
    if trimmed.is_empty() || trimmed.len() > 8 {
        return false;
    }
    let mut lower = [0u8; 8];
    let Some(n) = normalize_codec_ascii_neon(trimmed, &mut lower) else {
        return false;
    };
    let s = &lower[..n];
    bytes_eq_neon(s, b"1")
        || bytes_eq_neon(s, b"true")
        || bytes_eq_neon(s, b"yes")
        || bytes_eq_neon(s, b"on")
}

#[inline]
pub(crate) fn trim_ascii_ws(mut bytes: &[u8]) -> &[u8] {
    while let Some((&first, rest)) = bytes.split_first() {
        if first.is_ascii_whitespace() {
            bytes = rest;
        } else {
            break;
        }
    }
    while let Some((&last, rest)) = bytes.split_last() {
        if last.is_ascii_whitespace() {
            bytes = rest;
        } else {
            break;
        }
    }
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_policy_allows_all_qti_codecs_and_rejects_yasvara() {
        let qti_codecs: &[(&[u8], C2CodecKind, u8)] = &[
            (
                b"c2.qti.avc.decoder",
                C2CodecKind::AvcDecoderPrimary,
                CODEC_FLAG_OVERLAPS_YASVARA,
            ),
            (
                b"OMX.qcom.video.decoder.avc",
                C2CodecKind::AvcDecoderPrimary,
                CODEC_FLAG_OVERLAPS_YASVARA,
            ),
            (
                b"c2.qti.avc.decoder.secure",
                C2CodecKind::AvcDecoderVariant,
                CODEC_FLAG_SECURE,
            ),
            (
                b"c2.qti.avc.decoder.low_latency",
                C2CodecKind::AvcDecoderVariant,
                CODEC_FLAG_LOW_LATENCY,
            ),
            (
                b"c2.qti.dv.decoder",
                C2CodecKind::DolbyVisionDecoder,
                CODEC_FLAG_DOLBY_VISION,
            ),
            (
                b"c2.qti.dv.decoder.secure",
                C2CodecKind::DolbyVisionDecoder,
                CODEC_FLAG_DOLBY_VISION | CODEC_FLAG_SECURE,
            ),
            (b"c2.qti.hevc.decoder", C2CodecKind::HevcDecoder, 0),
            (b"c2.qti.vp9.decoder", C2CodecKind::Vp9Decoder, 0),
            (b"c2.qti.av1.decoder", C2CodecKind::Av1Decoder, 0),
            (
                b"c2.qti.avc.encoder",
                C2CodecKind::VideoEncoder,
                CODEC_FLAG_ENCODER,
            ),
            (
                b"c2.qti.heic.encoder",
                C2CodecKind::ImageEncoder,
                CODEC_FLAG_ENCODER,
            ),
        ];

        for &(name, expected_kind, expected_flags) in qti_codecs {
            let dec = classify_codec(name, 0);
            assert_eq!(dec.action, C2PolicyAction::Allow as u8, "name={name:?}");
            assert_eq!(dec.kind, expected_kind as u8);
            assert_eq!(dec.flags, expected_flags);
            assert_eq!(dec.normalized_len as usize, name.len());
        }

        let yasvara = classify_codec(b"c2.yasvara.avc.decoder", 0);
        assert_eq!(yasvara.action, C2PolicyAction::RejectFiltered as u8);
        assert_eq!(yasvara.kind, C2CodecKind::YasvaraNative as u8);
    }

    #[test]
    fn test_overlap_filter_only_filters_primary_non_secure_avc() {
        let f = POLICY_FLAG_FILTER_YASVARA_OVERLAP;

        // Primary AVC and its OMX alias are filtered when opt-in flag is set.
        assert_eq!(
            classify_codec(b"c2.qti.avc.decoder", f).action,
            C2PolicyAction::RejectFiltered as u8
        );
        assert_eq!(
            classify_codec(b"OMX.qcom.video.decoder.avc", f).action,
            C2PolicyAction::RejectFiltered as u8
        );

        // Secure, low-latency, Dolby Vision, HEVC, VP9, AV1, and encoders MUST NEVER be filtered.
        for protected in [
            &b"c2.qti.avc.decoder.secure"[..],
            &b"c2.qti.avc.decoder.low_latency"[..],
            &b"c2.qti.dv.decoder"[..],
            &b"c2.qti.dv.decoder.secure"[..],
            &b"c2.qti.hevc.decoder"[..],
            &b"c2.qti.vp9.decoder"[..],
            &b"c2.qti.av1.decoder"[..],
            &b"c2.qti.avc.encoder"[..],
            &b"c2.qti.hevc.encoder.hdr"[..],
            &b"c2.qti.heic.encoder"[..],
        ] {
            assert_eq!(
                classify_codec(protected, f).action,
                C2PolicyAction::Allow as u8,
                "protected codec must never be filtered: {protected:?}"
            );
        }
    }

    #[test]
    fn test_invalid_and_unknown_codec_names() {
        assert_eq!(
            classify_codec(b"", 0).action,
            C2PolicyAction::RejectInvalid as u8
        );
        assert_eq!(
            classify_codec(b"c2.qti.avc\0.decoder", 0).action,
            C2PolicyAction::RejectInvalid as u8
        );
        assert_eq!(
            classify_codec(&[b'x'; MAX_CODEC_NAME_LEN + 1], 0).action,
            C2PolicyAction::RejectInvalid as u8
        );

        // Unknown future QTI codec passes through safely.
        let future = classify_codec(b"c2.qti.vvc.decoder.secure", POLICY_FLAG_FILTER_YASVARA_OVERLAP);
        assert_eq!(future.action, C2PolicyAction::Allow as u8);
        assert_eq!(future.kind, C2CodecKind::Unknown as u8);
        assert_eq!(future.flags, CODEC_FLAG_SECURE);
    }

    #[test]
    fn test_parse_bool_prop() {
        assert!(parse_bool_prop(b"1"));
        assert!(parse_bool_prop(b"true"));
        assert!(parse_bool_prop(b" TRUE "));
        assert!(parse_bool_prop(b"Yes\n"));
        assert!(parse_bool_prop(b"on"));
        assert!(!parse_bool_prop(b"0"));
        assert!(!parse_bool_prop(b"false"));
        assert!(!parse_bool_prop(b""));
        assert!(!parse_bool_prop(b"   "));
        assert!(!parse_bool_prop(b"123"));
    }
}
