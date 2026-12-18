//! `yasvara-rtp`: High-performance RTP/RTCP media engine for OSS VoLTE & ViLTE.
//!
//! Tuned for Qualcomm SM8735 (AArch64 NEON, `-sve,-sve2`) with portable scalar
//! fallbacks for x86_64 host unit testing.
//!
//! # Modules
//! - [`rtp`]: RFC 3550 RTP header/packet serialization, parsing, packetizer, and sequence tracking.
//! - [`rtcp`]: RFC 3550 RTCP SR/RR/SDES/BYE and RFC 4585 AVPF NACK/PLI compound packets.
//! - [`jitter`]: Adaptive VoLTE jitter buffer (20 ms frames, wraparound handling, PLC hooks).
//! - [`codec_audio`]: AMR-WB (RFC 4867), EVS (3GPP TS 26.445), and DTMF (RFC 4733).
//! - [`codec_video`]: ViLTE H.264/AVC (RFC 6184) and HEVC/H.265 (RFC 7798) packetization.
//! - [`neon_media`]: AArch64 NEON DSP & byte-swap fast-paths with scalar fallbacks.

#![deny(unsafe_op_in_unsafe_fn)]
#![warn(missing_docs)]

pub mod codec_audio;
pub mod codec_video;
pub mod jitter;
pub mod neon_media;
pub mod rtcp;
pub mod rtp;

pub use codec_audio::{
    AmrWbFrame, AmrWbMode, AmrWbPacket, DtmfEvent, DtmfGenerator, EvsCompactMode,
    EvsHeaderFullPacket, EvsMode, EvsTocEntry,
};
pub use codec_video::{
    split_annex_b, H264Depacketizer, H264Packetizer, HevcDepacketizer, HevcPacketizer,
};
pub use jitter::{
    AdaptiveJitterBuffer, ComfortNoisePlc, JitterConfig, JitterFrame, JitterStats, PlcHook,
    PopResult,
};
pub use rtcp::{
    ByePacket, NackEntry, NackPacket, PliPacket, ReceiverReport, ReceptionReport, RtcpError,
    RtcpPacket, SdesChunk, SdesItem, SdesItemType, SdesPacket, SenderReport,
};
pub use rtp::{RtpError, RtpExtension, RtpHeader, RtpPacket, RtpPacketizer, RtpSeqTracker};
