// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Pure `#![no_std]` BitTorrent Peer Wire Protocol:
//! - BEP-3 Handshake + Framed Messages
//! - BEP-10 Extension Protocol (`ut_metadata`, `ut_pex`)
//! - BEP-9 Metadata Exchange (`magnet:` -> raw `info` dict with SHA-1 verify)
//! - BEP-11 Peer Exchange (`ut_pex` compact IPv4 peers)
//! - Clean-room RC4 drop-1024 cipher helper for MSE/PE stream obfuscation

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use crate::bencode::{encode_bencode, parse_bencode, BVal};
use crate::sys::{spawn_thread, Mutex, PollEvents, TcpSocket};
use crate::tls::sha1;
use crate::tracker::{parse_compact_peers, parse_compact_peers6, PeerAddr};

pub const HANDSHAKE_LEN: usize = 68;
pub const PROTOCOL_STR: &[u8; 19] = b"BitTorrent protocol";
pub const EXT_BIT_BEP10: u8 = 0x10;
pub const EXT_BIT_DHT: u8 = 0x01;
pub const MAX_MSG_LEN: usize = 2 * 1024 * 1024;
pub const METADATA_PIECE_SIZE: usize = 16 * 1024;
pub const MAX_METADATA_SIZE: usize = 16 * 1024 * 1024;

pub const EXT_ID_HANDSHAKE: u8 = 0;
pub const LOCAL_UT_METADATA_ID: u8 = 1;
pub const LOCAL_UT_PEX_ID: u8 = 2;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Handshake {
    pub reserved: [u8; 8],
    pub info_hash: [u8; 20],
    pub peer_id: [u8; 20],
}

impl Handshake {
    pub fn new(info_hash: [u8; 20], peer_id: [u8; 20]) -> Self {
        let mut reserved = [0u8; 8];
        reserved[5] |= EXT_BIT_BEP10;
        reserved[7] |= EXT_BIT_DHT;
        Self {
            reserved,
            info_hash,
            peer_id,
        }
    }

    #[inline]
    pub fn supports_ext(&self) -> bool {
        (self.reserved[5] & EXT_BIT_BEP10) != 0
    }

    pub fn encode(&self) -> [u8; HANDSHAKE_LEN] {
        let mut buf = [0u8; HANDSHAKE_LEN];
        buf[0] = 19;
        buf[1..20].copy_from_slice(PROTOCOL_STR);
        buf[20..28].copy_from_slice(&self.reserved);
        buf[28..48].copy_from_slice(&self.info_hash);
        buf[48..68].copy_from_slice(&self.peer_id);
        buf
    }

    pub fn decode(buf: &[u8; HANDSHAKE_LEN]) -> Result<Self, String> {
        if buf[0] != 19 || &buf[1..20] != PROTOCOL_STR {
            return Err(String::from("invalid BitTorrent protocol header"));
        }
        let mut reserved = [0u8; 8];
        let mut info_hash = [0u8; 20];
        let mut peer_id = [0u8; 20];
        reserved.copy_from_slice(&buf[20..28]);
        info_hash.copy_from_slice(&buf[28..48]);
        peer_id.copy_from_slice(&buf[48..68]);
        Ok(Self {
            reserved,
            info_hash,
            peer_id,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PeerMsg {
    KeepAlive,
    Choke,
    Unchoke,
    Interested,
    NotInterested,
    Have(u32),
    Bitfield(Vec<u8>),
    Request {
        index: u32,
        begin: u32,
        length: u32,
    },
    Piece {
        index: u32,
        begin: u32,
        block: Vec<u8>,
    },
    Cancel {
        index: u32,
        begin: u32,
        length: u32,
    },
    Port(u16),
    HaveAll,
    HaveNone,
    Extended {
        ext_id: u8,
        payload: Vec<u8>,
    },
    Ignored(u8),
}

impl PeerMsg {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        match self {
            PeerMsg::KeepAlive => out.extend_from_slice(&0u32.to_be_bytes()),
            PeerMsg::Choke => {
                out.extend_from_slice(&1u32.to_be_bytes());
                out.push(0);
            }
            PeerMsg::Unchoke => {
                out.extend_from_slice(&1u32.to_be_bytes());
                out.push(1);
            }
            PeerMsg::Interested => {
                out.extend_from_slice(&1u32.to_be_bytes());
                out.push(2);
            }
            PeerMsg::NotInterested => {
                out.extend_from_slice(&1u32.to_be_bytes());
                out.push(3);
            }
            PeerMsg::Have(idx) => {
                out.extend_from_slice(&5u32.to_be_bytes());
                out.push(4);
                out.extend_from_slice(&idx.to_be_bytes());
            }
            PeerMsg::Bitfield(bits) => {
                let len = (1 + bits.len()) as u32;
                out.reserve(4 + len as usize);
                out.extend_from_slice(&len.to_be_bytes());
                out.push(5);
                out.extend_from_slice(bits);
            }
            PeerMsg::Request {
                index,
                begin,
                length,
            } => {
                out.extend_from_slice(&13u32.to_be_bytes());
                out.push(6);
                out.extend_from_slice(&index.to_be_bytes());
                out.extend_from_slice(&begin.to_be_bytes());
                out.extend_from_slice(&length.to_be_bytes());
            }
            PeerMsg::Piece {
                index,
                begin,
                block,
            } => {
                let len = (9 + block.len()) as u32;
                out.reserve(4 + len as usize);
                out.extend_from_slice(&len.to_be_bytes());
                out.push(7);
                out.extend_from_slice(&index.to_be_bytes());
                out.extend_from_slice(&begin.to_be_bytes());
                out.extend_from_slice(block);
            }
            PeerMsg::Cancel {
                index,
                begin,
                length,
            } => {
                out.extend_from_slice(&13u32.to_be_bytes());
                out.push(8);
                out.extend_from_slice(&index.to_be_bytes());
                out.extend_from_slice(&begin.to_be_bytes());
                out.extend_from_slice(&length.to_be_bytes());
            }
            PeerMsg::Port(port) => {
                out.extend_from_slice(&3u32.to_be_bytes());
                out.push(9);
                out.extend_from_slice(&port.to_be_bytes());
            }
            PeerMsg::HaveAll => {
                out.extend_from_slice(&1u32.to_be_bytes());
                out.push(14);
            }
            PeerMsg::HaveNone => {
                out.extend_from_slice(&1u32.to_be_bytes());
                out.push(15);
            }
            PeerMsg::Extended { ext_id, payload } => {
                let len = (2 + payload.len()) as u32;
                out.reserve(4 + len as usize);
                out.extend_from_slice(&len.to_be_bytes());
                out.push(20);
                out.push(*ext_id);
                out.extend_from_slice(payload);
            }
            PeerMsg::Ignored(_) => {}
        }
        out
    }

    pub fn decode(body: &[u8]) -> Result<Self, String> {
        if body.is_empty() {
            return Ok(PeerMsg::KeepAlive);
        }
        let id = body[0];
        let payload = &body[1..];
        match id {
            0 if payload.is_empty() => Ok(PeerMsg::Choke),
            1 if payload.is_empty() => Ok(PeerMsg::Unchoke),
            2 if payload.is_empty() => Ok(PeerMsg::Interested),
            3 if payload.is_empty() => Ok(PeerMsg::NotInterested),
            4 if payload.len() == 4 => Ok(PeerMsg::Have(read_u32_be(&payload[0..4]))),
            5 => Ok(PeerMsg::Bitfield(payload.to_vec())),
            6 if payload.len() == 12 => Ok(PeerMsg::Request {
                index: read_u32_be(&payload[0..4]),
                begin: read_u32_be(&payload[4..8]),
                length: read_u32_be(&payload[8..12]),
            }),
            7 if payload.len() >= 8 => Ok(PeerMsg::Piece {
                index: read_u32_be(&payload[0..4]),
                begin: read_u32_be(&payload[4..8]),
                block: payload[8..].to_vec(),
            }),
            8 if payload.len() == 12 => Ok(PeerMsg::Cancel {
                index: read_u32_be(&payload[0..4]),
                begin: read_u32_be(&payload[4..8]),
                length: read_u32_be(&payload[8..12]),
            }),
            9 if payload.len() == 2 => {
                Ok(PeerMsg::Port(u16::from_be_bytes([payload[0], payload[1]])))
            }
            14 if payload.is_empty() => Ok(PeerMsg::HaveAll),
            15 if payload.is_empty() => Ok(PeerMsg::HaveNone),
            20 if !payload.is_empty() => Ok(PeerMsg::Extended {
                ext_id: payload[0],
                payload: payload[1..].to_vec(),
            }),
            // Gracefully ignore BEP-6 Fast Extension (Suggest=13, Reject=16, AllowedFast=17)
            // and any future extension message IDs rather than dropping healthy peers.
            _ => Ok(PeerMsg::Ignored(id)),
        }
    }
}

#[inline]
fn read_u32_be(b: &[u8]) -> u32 {
    u32::from_be_bytes([b[0], b[1], b[2], b[3]])
}

pub const DEFAULT_MIN_PIPELINE_DEPTH: usize = 8;
pub const DEFAULT_MAX_PIPELINE_DEPTH: usize = 256;
pub const DEFAULT_INITIAL_PIPELINE_DEPTH: usize = 16;
pub const DEFAULT_INITIAL_TIMEOUT_MS: u64 = 16_000;
pub const DEFAULT_MIN_TIMEOUT_MS: u64 = 5_000;
pub const DEFAULT_MAX_TIMEOUT_MS: u64 = 30_000;
pub const PIPELINE_BLOCK_BYTES: u64 = 16 * 1024;

/// Transfer mode governing outbound data-serving invariants.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransferMode {
    /// Strict leecher-only mode: never emit outbound `PeerMsg::Piece` payloads,
    /// never serve incoming `PeerMsg::Request`, never unchoke remote peers for upload,
    /// and stop immediately once download + SHA-1 verification complete.
    DownloadOnly,
    /// Standard bidirectional mode (not enabled by default).
    Standard,
}

impl Default for TransferMode {
    fn default() -> Self {
        TransferMode::DownloadOnly
    }
}

/// Reason an outbound wire message or upload action was rejected by `TransferMode`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutboundBlocked {
    PieceUploadForbidden,
    UnchokeForbiddenInDownloadOnly,
}

/// Hard-enforced upload guard for peer protocol handling.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerUploadGuard {
    mode: TransferMode,
    blocked_requests: u64,
    blocked_unchokes: u64,
    blocked_pieces: u64,
}

impl PeerUploadGuard {
    pub const fn new(mode: TransferMode) -> Self {
        Self {
            mode,
            blocked_requests: 0,
            blocked_unchokes: 0,
            blocked_pieces: 0,
        }
    }

    #[inline]
    pub const fn mode(&self) -> TransferMode {
        self.mode
    }

    #[inline]
    pub const fn blocked_requests(&self) -> u64 {
        self.blocked_requests
    }

    #[inline]
    pub const fn blocked_unchokes(&self) -> u64 {
        self.blocked_unchokes
    }

    #[inline]
    pub const fn blocked_pieces(&self) -> u64 {
        self.blocked_pieces
    }

    /// Enforce transfer mode on an outbound `PeerMsg` before encoding/sending.
    pub fn check_outbound(&mut self, msg: &PeerMsg) -> Result<(), OutboundBlocked> {
        match PeerConn::validate_outbound(self.mode, msg) {
            Ok(()) => Ok(()),
            Err(OutboundBlocked::PieceUploadForbidden) => {
                self.blocked_pieces = self.blocked_pieces.saturating_add(1);
                Err(OutboundBlocked::PieceUploadForbidden)
            }
            Err(OutboundBlocked::UnchokeForbiddenInDownloadOnly) => {
                self.blocked_unchokes = self.blocked_unchokes.saturating_add(1);
                Err(OutboundBlocked::UnchokeForbiddenInDownloadOnly)
            }
        }
    }

    /// Handle an incoming `PeerMsg::Request` from a remote peer.
    /// In `DownloadOnly` mode, always rejects without reading storage or emitting `PeerMsg::Piece`.
    pub fn handle_incoming_request(
        &mut self,
        _index: u32,
        _begin: u32,
        _length: u32,
    ) -> Result<Option<PeerMsg>, OutboundBlocked> {
        if self.mode == TransferMode::DownloadOnly {
            self.blocked_requests = self.blocked_requests.saturating_add(1);
            return Err(OutboundBlocked::PieceUploadForbidden);
        }
        Ok(None)
    }

    /// Whether optimistic unchoke or any upload scheduler path may unchoke a remote peer.
    pub fn allow_unchoke(&mut self) -> bool {
        if self.mode == TransferMode::DownloadOnly {
            self.blocked_unchokes = self.blocked_unchokes.saturating_add(1);
            return false;
        }
        true
    }
}

/// Configuration for per-peer BDP-adaptive 16 KiB block pipelining.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PipelineConfig {
    pub min_depth: usize,
    pub max_depth: usize,
    pub initial_depth: usize,
    pub initial_timeout_ms: u64,
    pub min_timeout_ms: u64,
    pub max_timeout_ms: u64,
}

impl Default for PipelineConfig {
    fn default() -> Self {
        Self {
            min_depth: DEFAULT_MIN_PIPELINE_DEPTH,
            max_depth: DEFAULT_MAX_PIPELINE_DEPTH,
            initial_depth: DEFAULT_INITIAL_PIPELINE_DEPTH,
            initial_timeout_ms: DEFAULT_INITIAL_TIMEOUT_MS,
            min_timeout_ms: DEFAULT_MIN_TIMEOUT_MS,
            max_timeout_ms: DEFAULT_MAX_TIMEOUT_MS,
        }
    }
}

impl PipelineConfig {
    pub fn sanitized(&self) -> Self {
        let min_depth = self.min_depth.max(1);
        let max_depth = self.max_depth.max(min_depth);
        let initial_depth = self.initial_depth.clamp(min_depth, max_depth);
        let min_timeout_ms = self.min_timeout_ms.max(1_000);
        let max_timeout_ms = self.max_timeout_ms.max(min_timeout_ms);
        let initial_timeout_ms = self
            .initial_timeout_ms
            .clamp(min_timeout_ms, max_timeout_ms);
        Self {
            min_depth,
            max_depth,
            initial_depth,
            initial_timeout_ms,
            min_timeout_ms,
            max_timeout_ms,
        }
    }
}

/// Default upper bound for the nonblocking per-peer transmit queue (1 MiB).
pub const DEFAULT_MAX_TX_QUEUE_BYTES: usize = 1024 * 1024;
/// Maximum buffered inbound bytes before rejecting an oversized/unbounded stream.
pub const MAX_RX_BUFFER_BYTES: usize = MAX_MSG_LEN + 64 * 1024;
/// Sliding window duration (ms) for aging baseline `min_rtt_ms`.
const MIN_RTT_WINDOW_MS: u64 = 15_000;
/// Minimum interval (ms) between consecutive RTT-inflation backoff steps.
const RTT_BACKOFF_COOLDOWN_MS: u64 = 500;
/// Minimum interval (ms) between consecutive timeout-batch halving steps.
const TIMEOUT_BACKOFF_COOLDOWN_MS: u64 = 500;

/// Per-peer adaptive BDP block pipeline controller using integer EWMA RTT and throughput.
/// Deterministic, overflow-safe, and `#![no_std]` compatible.
#[derive(Clone, Debug)]
pub struct AdaptivePipeline {
    cfg: PipelineConfig,
    current_depth: usize,
    ewma_rtt_ms: u64,
    rtt_var_ms: u64,
    min_rtt_ms: u64,
    min_rtt_updated_ms: u64,
    ewma_throughput_bps: u64,
    window_start_ms: u64,
    window_bytes: u64,
    samples: u64,
    stable_windows: u32,
    consecutive_timeouts: u32,
    cooldown_until_ms: u64,
    last_rtt_backoff_ms: Option<u64>,
    last_timeout_backoff_ms: Option<u64>,
    remote_reqq: Option<usize>,
}

impl AdaptivePipeline {
    pub fn new(cfg: PipelineConfig, now_ms: u64) -> Self {
        let cfg = cfg.sanitized();
        Self {
            current_depth: cfg.initial_depth,
            cfg,
            ewma_rtt_ms: 0,
            rtt_var_ms: 0,
            min_rtt_ms: u64::MAX,
            min_rtt_updated_ms: now_ms,
            ewma_throughput_bps: 0,
            window_start_ms: now_ms,
            window_bytes: 0,
            samples: 0,
            stable_windows: 0,
            consecutive_timeouts: 0,
            cooldown_until_ms: 0,
            last_rtt_backoff_ms: None,
            last_timeout_backoff_ms: None,
            remote_reqq: None,
        }
    }

    #[inline]
    pub fn effective_max_depth(&self) -> usize {
        match self.remote_reqq {
            Some(reqq) if reqq > 0 => self.cfg.max_depth.min(reqq).max(1),
            _ => self.cfg.max_depth,
        }
    }

    #[inline]
    pub fn effective_min_depth(&self) -> usize {
        self.cfg.min_depth.min(self.effective_max_depth())
    }

    /// Record remote peer's advertised BEP-10 `reqq` queue limit and clamp active depth.
    pub fn set_remote_reqq(&mut self, reqq: usize) {
        if reqq > 0 {
            self.remote_reqq = Some(reqq);
            let max_d = self.effective_max_depth();
            let min_d = self.effective_min_depth();
            self.current_depth = self.current_depth.clamp(min_d, max_d);
        }
    }

    #[inline]
    pub fn remote_reqq(&self) -> Option<usize> {
        self.remote_reqq
    }

    #[inline]
    pub fn current_depth(&self) -> usize {
        self.current_depth
    }

    #[inline]
    pub fn ewma_rtt_ms(&self) -> u64 {
        self.ewma_rtt_ms
    }

    #[inline]
    pub fn rtt_var_ms(&self) -> u64 {
        self.rtt_var_ms
    }

    #[inline]
    pub fn min_rtt_ms(&self) -> Option<u64> {
        if self.min_rtt_ms == u64::MAX {
            None
        } else {
            Some(self.min_rtt_ms)
        }
    }

    #[inline]
    pub fn ewma_throughput_bps(&self) -> u64 {
        self.ewma_throughput_bps
    }

    #[inline]
    pub fn consecutive_timeouts(&self) -> u32 {
        self.consecutive_timeouts
    }

    #[inline]
    pub fn config(&self) -> PipelineConfig {
        self.cfg
    }

    /// Adaptive per-block request timeout (ms), starting in the 15–20 s range and
    /// adjusting from observed EWMA RTT + variance within safe lower/upper bounds.
    pub fn request_timeout_ms(&self) -> u64 {
        if self.samples < 4 || self.ewma_rtt_ms == 0 {
            return self.cfg.initial_timeout_ms;
        }
        let rto = self
            .ewma_rtt_ms
            .saturating_mul(4)
            .saturating_add(self.rtt_var_ms.saturating_mul(4))
            .saturating_add(4_000);
        rto.clamp(self.cfg.min_timeout_ms, self.cfg.max_timeout_ms)
    }

    /// Compute the BDP-derived 16 KiB block queue depth clamped to `[effective_min_depth, effective_max_depth]`.
    pub fn compute_bdp_target_depth(&self) -> usize {
        let min_d = self.effective_min_depth();
        let max_d = self.effective_max_depth();
        if self.ewma_throughput_bps == 0 {
            return min_d;
        }
        let rtt = self.ewma_rtt_ms.max(1) as u128;
        let bps = self.ewma_throughput_bps as u128;
        let bdp_bytes = bps.saturating_mul(rtt) / 1_000;
        // 2x BDP headroom for jitter/ACK batching, with a 200 ms queue-time floor for ultra-low-RTT LAN links.
        let queue_floor = bps.saturating_mul(200) / 1_000;
        let target_bytes = bdp_bytes.saturating_mul(2).max(queue_floor);
        let blocks = target_bytes.saturating_add(PIPELINE_BLOCK_BYTES as u128 - 1)
            / (PIPELINE_BLOCK_BYTES as u128);
        let clamped = blocks.min(usize::MAX as u128) as usize;
        clamped.clamp(min_d, max_d)
    }

    /// Record a received block with its optional observed RTT (`Option<u64>` ms) at monotonic `now_ms`.
    /// When `rtt_ms` is `None` (missing/unmatched RTT), throughput is still updated without
    /// poisoning `min_rtt_ms` or `ewma_rtt_ms` with a synthetic fallback value.
    pub fn on_block_received(&mut self, block_bytes: usize, rtt_ms: Option<u64>, now_ms: u64) {
        let min_d = self.effective_min_depth();
        let max_d = self.effective_max_depth();
        self.consecutive_timeouts = 0;

        let mut rtt_inflated = false;
        if let Some(raw_rtt) = rtt_ms {
            let rtt_sample = raw_rtt.clamp(1, 60_000);
            if self.samples == 0 {
                self.ewma_rtt_ms = rtt_sample;
                self.rtt_var_ms = rtt_sample / 2;
                self.min_rtt_ms = rtt_sample;
                self.min_rtt_updated_ms = now_ms;
            } else {
                let diff = rtt_sample.abs_diff(self.ewma_rtt_ms);
                self.rtt_var_ms = (self.rtt_var_ms.saturating_mul(3).saturating_add(diff)) / 4;
                self.ewma_rtt_ms = (self
                    .ewma_rtt_ms
                    .saturating_mul(7)
                    .saturating_add(rtt_sample))
                    / 8;
                if rtt_sample <= self.min_rtt_ms {
                    self.min_rtt_ms = rtt_sample;
                    self.min_rtt_updated_ms = now_ms;
                } else if now_ms.saturating_sub(self.min_rtt_updated_ms) >= MIN_RTT_WINDOW_MS {
                    // Age baseline min_rtt_ms so a stale low sample never permanently pins congestion detection.
                    self.min_rtt_ms = self.ewma_rtt_ms.min(rtt_sample);
                    self.min_rtt_updated_ms = now_ms;
                }
            }
            self.samples = self.samples.saturating_add(1);

            // Detect significant RTT inflation relative to windowed baseline min RTT.
            rtt_inflated = self.samples >= 4
                && self.min_rtt_ms < u64::MAX
                && (self.ewma_rtt_ms > self.min_rtt_ms.saturating_mul(2).saturating_add(50)
                    || rtt_sample > self.min_rtt_ms.saturating_mul(3).saturating_add(100));

            if rtt_inflated {
                let can_backoff = self
                    .last_rtt_backoff_ms
                    .is_none_or(|last| now_ms.saturating_sub(last) >= RTT_BACKOFF_COOLDOWN_MS);
                if can_backoff {
                    let reduced = (self.current_depth.saturating_mul(3) / 4)
                        .min(self.current_depth.saturating_sub(1));
                    self.current_depth = reduced.max(min_d);
                    self.last_rtt_backoff_ms = Some(now_ms);
                    self.stable_windows = 0;
                    self.cooldown_until_ms = now_ms.saturating_add(1_000);
                }
            }
        }

        // Accumulate bytes in the current throughput observation window.
        self.window_bytes = self.window_bytes.saturating_add(block_bytes as u64);
        let elapsed = now_ms.saturating_sub(self.window_start_ms);
        if elapsed >= 250 || (elapsed >= 50 && self.window_bytes >= 256 * 1024) {
            let inst_bps = ((self.window_bytes as u128).saturating_mul(1_000)
                / (elapsed.max(1) as u128))
                .min(u64::MAX as u128) as u64;
            if self.ewma_throughput_bps == 0 {
                self.ewma_throughput_bps = inst_bps;
            } else {
                self.ewma_throughput_bps = (self
                    .ewma_throughput_bps
                    .saturating_mul(3)
                    .saturating_add(inst_bps))
                    / 4;
            }
            self.window_bytes = 0;
            self.window_start_ms = now_ms;

            if !rtt_inflated {
                self.stable_windows = self.stable_windows.saturating_add(1);
                let target = self.compute_bdp_target_depth();
                if target > self.current_depth {
                    // Require >= 2 consecutive clean windows and cooldown expiry so brief spikes don't overshoot.
                    if now_ms >= self.cooldown_until_ms && self.stable_windows >= 2 {
                        let step = ((target - self.current_depth) / 4).clamp(1, 8);
                        self.current_depth = (self.current_depth + step).min(target).min(max_d);
                    }
                } else if target < self.current_depth {
                    let step = ((self.current_depth - target) / 4).max(1);
                    self.current_depth = self.current_depth.saturating_sub(step).max(min_d);
                }
            }
        }
    }

    /// Multiplicatively back off pipeline depth once per timeout batch / cooldown interval
    /// so a batch of simultaneous expirations does not collapse depth from max to min.
    pub fn on_timeout_batch(&mut self, expired_count: usize, now_ms: u64) {
        if expired_count == 0 {
            return;
        }
        let min_d = self.effective_min_depth();
        self.consecutive_timeouts = self.consecutive_timeouts.saturating_add(1);
        self.stable_windows = 0;
        let can_backoff = self
            .last_timeout_backoff_ms
            .is_none_or(|last| now_ms.saturating_sub(last) >= TIMEOUT_BACKOFF_COOLDOWN_MS);
        if can_backoff {
            self.current_depth = (self.current_depth / 2).max(min_d);
            self.last_timeout_backoff_ms = Some(now_ms);
        }
        self.cooldown_until_ms = now_ms.saturating_add(2_000);
    }

    /// Back off pipeline depth for a single timeout event.
    pub fn on_timeout(&mut self, now_ms: u64) {
        self.on_timeout_batch(1, now_ms);
    }

    /// Back off pipeline depth on peer instability (choke, invalid/corrupt block, etc.).
    pub fn on_peer_instability(&mut self, now_ms: u64) {
        let min_d = self.effective_min_depth();
        self.stable_windows = 0;
        self.current_depth = (self.current_depth / 2).max(min_d);
        self.cooldown_until_ms = now_ms.saturating_add(2_000);
    }
}

/// Incremental nonblocking BitTorrent wire-frame reader.
/// Handles arbitrary TCP fragmentation (1-byte header splits, partial payloads, coalesced frames)
/// and enforces `max_msg_len` BEFORE allocating or buffering oversized bodies.
#[derive(Clone, Debug)]
pub struct FrameReader {
    buf: Vec<u8>,
    read_pos: usize,
    max_msg_len: usize,
}

impl Default for FrameReader {
    fn default() -> Self {
        Self::new()
    }
}

impl FrameReader {
    pub fn new() -> Self {
        Self::with_max_msg_len(MAX_MSG_LEN)
    }

    pub fn with_max_msg_len(max_msg_len: usize) -> Self {
        Self {
            buf: Vec::new(),
            read_pos: 0,
            max_msg_len,
        }
    }

    #[inline]
    pub fn buffered_len(&self) -> usize {
        self.buf.len().saturating_sub(self.read_pos)
    }

    pub fn push_bytes(&mut self, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        if self.read_pos == self.buf.len() {
            self.buf.clear();
            self.read_pos = 0;
        }
        self.buf.extend_from_slice(data);
    }

    /// Inspect and decode the next complete framed `PeerMsg` if available.
    /// - Returns `Ok(None)` when fewer than 4 header bytes or fewer than `4 + len` bytes are buffered.
    /// - Immediately returns `Err(...)` if the 4-byte length prefix exceeds `max_msg_len`.
    pub fn try_pop_msg(&mut self) -> Result<Option<PeerMsg>, String> {
        let avail = self.buffered_len();
        if avail < 4 {
            return Ok(None);
        }
        let hdr = &self.buf[self.read_pos..self.read_pos + 4];
        let len = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
        if len > self.max_msg_len {
            return Err(format!("peer message too large: {len}"));
        }
        if len == 0 {
            self.advance(4);
            return Ok(Some(PeerMsg::KeepAlive));
        }
        let frame_total = 4usize
            .checked_add(len)
            .ok_or_else(|| String::from("peer message length overflow"))?;
        if avail < frame_total {
            return Ok(None);
        }
        let msg = PeerMsg::decode(&self.buf[self.read_pos + 4..self.read_pos + frame_total])?;
        self.advance(frame_total);
        Ok(Some(msg))
    }

    fn advance(&mut self, n: usize) {
        self.read_pos = (self.read_pos + n).min(self.buf.len());
        if self.read_pos == self.buf.len() {
            self.buf.clear();
            self.read_pos = 0;
        } else if self.read_pos >= 64 * 1024 {
            self.buf.drain(..self.read_pos);
            self.read_pos = 0;
        }
    }
}

/// Bounded nonblocking transmit queue supporting partial writes across `EAGAIN` / `POLLOUT`.
#[derive(Clone, Debug)]
pub struct TxQueue {
    buf: Vec<u8>,
    write_pos: usize,
    max_bytes: usize,
}

impl Default for TxQueue {
    fn default() -> Self {
        Self::new()
    }
}

impl TxQueue {
    pub fn new() -> Self {
        Self::with_capacity_limit(DEFAULT_MAX_TX_QUEUE_BYTES)
    }

    pub fn with_capacity_limit(max_bytes: usize) -> Self {
        Self {
            buf: Vec::new(),
            write_pos: 0,
            max_bytes: max_bytes.max(64),
        }
    }

    #[inline]
    pub fn pending_len(&self) -> usize {
        self.buf.len().saturating_sub(self.write_pos)
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.pending_len() == 0
    }

    #[inline]
    pub fn pending_slice(&self) -> &[u8] {
        &self.buf[self.write_pos..]
    }

    pub fn enqueue(&mut self, bytes: &[u8]) -> Result<(), String> {
        if bytes.is_empty() {
            return Ok(());
        }
        if self.write_pos == self.buf.len() {
            self.buf.clear();
            self.write_pos = 0;
        }
        if self.pending_len().saturating_add(bytes.len()) > self.max_bytes {
            return Err(String::from("peer tx queue overflow"));
        }
        self.buf.extend_from_slice(bytes);
        Ok(())
    }

    pub fn advance(&mut self, n: usize) {
        self.write_pos = (self.write_pos + n).min(self.buf.len());
        if self.write_pos == self.buf.len() {
            self.buf.clear();
            self.write_pos = 0;
        } else if self.write_pos >= 64 * 1024 {
            self.buf.drain(..self.write_pos);
            self.write_pos = 0;
        }
    }
}

pub struct PeerConn {
    sock: TcpSocket,
    mode: TransferMode,
    rx: FrameReader,
    tx: TxQueue,
    nonblocking: bool,
}

impl PeerConn {
    pub fn connect(addr: &PeerAddr, timeout_ms: u64) -> Result<Self, String> {
        Self::connect_with_mode(addr, timeout_ms, TransferMode::DownloadOnly)
    }

    pub fn connect_with_mode(
        addr: &PeerAddr,
        timeout_ms: u64,
        mode: TransferMode,
    ) -> Result<Self, String> {
        let sock = if let Some(ip6) = addr.ip6 {
            TcpSocket::connect_ipv6(ip6, addr.port, timeout_ms)?
        } else {
            TcpSocket::connect_ipv4(addr.ip, addr.port, timeout_ms)?
        };
        sock.set_timeouts(15_000, 15_000);
        Ok(Self {
            sock,
            mode,
            rx: FrameReader::new(),
            tx: TxQueue::new(),
            nonblocking: false,
        })
    }

    pub fn set_io_timeouts(&self, read_ms: u64, write_ms: u64) {
        self.sock.set_timeouts(read_ms, write_ms);
    }

    #[inline]
    pub fn transfer_mode(&self) -> TransferMode {
        self.mode
    }

    pub fn set_nonblocking(&mut self, nonblocking: bool) -> Result<(), String> {
        self.sock.set_nonblocking(nonblocking)?;
        self.nonblocking = nonblocking;
        Ok(())
    }

    /// Hard wire-level outbound policy check.
    /// In `TransferMode::DownloadOnly`, `PeerMsg::Piece` and `PeerMsg::Unchoke` are strictly forbidden.
    pub fn validate_outbound(mode: TransferMode, msg: &PeerMsg) -> Result<(), OutboundBlocked> {
        if mode == TransferMode::DownloadOnly {
            match msg {
                PeerMsg::Piece { .. } => return Err(OutboundBlocked::PieceUploadForbidden),
                PeerMsg::Unchoke => return Err(OutboundBlocked::UnchokeForbiddenInDownloadOnly),
                _ => {}
            }
        }
        Ok(())
    }

    fn enforce_outbound(&self, msg: &PeerMsg) -> Result<(), String> {
        Self::validate_outbound(self.mode, msg).map_err(|reason| match reason {
            OutboundBlocked::PieceUploadForbidden => {
                String::from("download-only invariant: outbound PeerMsg::Piece blocked")
            }
            OutboundBlocked::UnchokeForbiddenInDownloadOnly => {
                String::from("download-only invariant: outbound PeerMsg::Unchoke blocked")
            }
        })
    }

    pub fn perform_handshake(
        &mut self,
        info_hash: [u8; 20],
        peer_id: [u8; 20],
    ) -> Result<Handshake, String> {
        let out = Handshake::new(info_hash, peer_id).encode();
        self.sock.write_all(&out)?;
        let mut resp = [0u8; HANDSHAKE_LEN];
        self.sock.read_exact(&mut resp)?;
        let hs = Handshake::decode(&resp)?;
        if hs.info_hash != info_hash {
            return Err(String::from("peer info_hash mismatch"));
        }
        Ok(hs)
    }

    pub fn send_msg(&mut self, msg: &PeerMsg) -> Result<(), String> {
        self.enforce_outbound(msg)?;
        self.sock.write_all(&msg.encode())
    }

    /// Enqueue a framed message onto the bounded nonblocking TX queue,
    /// enforcing `TransferMode` at the lowest outbound enqueue boundary.
    pub fn queue_msg(&mut self, msg: &PeerMsg) -> Result<(), String> {
        self.enforce_outbound(msg)?;
        self.tx.enqueue(&msg.encode())
    }

    #[inline]
    pub fn has_pending_tx(&self) -> bool {
        !self.tx.is_empty()
    }

    #[inline]
    pub fn pending_tx_bytes(&self) -> usize {
        self.tx.pending_len()
    }

    /// Poll for `POLLIN` (always) and `POLLOUT` (only when outbound bytes are queued).
    pub fn poll_io(&self, timeout_ms: u64) -> Result<PollEvents, String> {
        self.sock
            .poll_events(true, self.has_pending_tx(), timeout_ms)
    }

    /// Flush queued outbound bytes without blocking. Stops cleanly on `EAGAIN`.
    pub fn flush_tx_nonblocking(&mut self) -> Result<usize, String> {
        let mut total = 0usize;
        while !self.tx.is_empty() {
            match self.sock.write_nonblocking(self.tx.pending_slice())? {
                Some(0) => return Err(String::from("tcp nonblocking write returned 0")),
                Some(n) => {
                    self.tx.advance(n);
                    total = total.saturating_add(n);
                }
                None => break,
            }
        }
        Ok(total)
    }

    /// Nonblocking incremental read + frame decode loop.
    /// Appends decoded messages to `out_msgs` up to `max_msgs` and returns `Ok(true)` if EOF was reached.
    /// Never blocks on partial headers or partial payloads.
    pub fn pump_rx_nonblocking(
        &mut self,
        out_msgs: &mut Vec<PeerMsg>,
        max_msgs: usize,
    ) -> Result<bool, String> {
        while out_msgs.len() < max_msgs {
            match self.rx.try_pop_msg()? {
                Some(msg) => out_msgs.push(msg),
                None => break,
            }
        }
        if out_msgs.len() >= max_msgs {
            return Ok(false);
        }

        let mut scratch = [0u8; 32 * 1024];
        for _ in 0..16 {
            if out_msgs.len() >= max_msgs {
                break;
            }
            if self.rx.buffered_len() > MAX_RX_BUFFER_BYTES {
                return Err(String::from("peer rx buffer overflow"));
            }
            match self.sock.read_nonblocking(&mut scratch)? {
                None => break,
                Some(0) => return Ok(true),
                Some(n) => {
                    self.rx.push_bytes(&scratch[..n]);
                    while out_msgs.len() < max_msgs {
                        match self.rx.try_pop_msg()? {
                            Some(msg) => out_msgs.push(msg),
                            None => break,
                        }
                    }
                }
            }
        }
        Ok(false)
    }

    pub fn poll_readable(&self, timeout_ms: u64) -> Result<bool, String> {
        self.sock.poll_readable(timeout_ms)
    }

    pub fn recv_msg(&mut self) -> Result<PeerMsg, String> {
        let mut len_buf = [0u8; 4];
        self.sock.read_exact(&mut len_buf)?;
        let len = u32::from_be_bytes(len_buf) as usize;
        if len == 0 {
            return Ok(PeerMsg::KeepAlive);
        }
        if len > MAX_MSG_LEN {
            return Err(format!("peer message too large: {len}"));
        }
        let mut body = vec![0u8; len];
        self.sock.read_exact(&mut body)?;
        PeerMsg::decode(&body)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExtHandshake {
    pub ut_metadata: Option<u8>,
    pub ut_pex: Option<u8>,
    pub metadata_size: Option<u64>,
    pub reqq: Option<usize>,
}

pub fn build_ext_handshake(
    ut_metadata_id: u8,
    ut_pex_id: u8,
    metadata_size: Option<u64>,
) -> Vec<u8> {
    build_ext_handshake_with_mode(
        ut_metadata_id,
        ut_pex_id,
        metadata_size,
        TransferMode::DownloadOnly,
    )
}

pub fn build_ext_handshake_with_mode(
    ut_metadata_id: u8,
    ut_pex_id: u8,
    metadata_size: Option<u64>,
    mode: TransferMode,
) -> Vec<u8> {
    let m = BVal::Dict(vec![
        (b"ut_metadata".as_slice(), BVal::Int(ut_metadata_id as i64)),
        (b"ut_pex".as_slice(), BVal::Int(ut_pex_id as i64)),
    ]);
    let advertised_reqq = match mode {
        TransferMode::DownloadOnly => 0i64,
        TransferMode::Standard => DEFAULT_MAX_PIPELINE_DEPTH as i64,
    };
    let mut entries = vec![
        (b"m".as_slice(), m),
        (b"reqq".as_slice(), BVal::Int(advertised_reqq)),
        (b"v".as_slice(), BVal::Bytes(b"YasvaraUnduh/1.0")),
    ];
    if let Some(sz) = metadata_size {
        entries.push((b"metadata_size".as_slice(), BVal::Int(sz as i64)));
    }
    encode_bencode(&BVal::Dict(entries))
}

pub fn parse_ext_handshake(payload: &[u8]) -> Result<ExtHandshake, String> {
    let (val, _) = parse_bencode(payload)?;
    let mut hs = ExtHandshake::default();
    if let Some(m) = val.dict_get(b"m") {
        if let Some(id) = m.dict_get(b"ut_metadata").and_then(|v| v.as_int()) {
            if id > 0 && id <= 255 {
                hs.ut_metadata = Some(id as u8);
            }
        }
        if let Some(id) = m.dict_get(b"ut_pex").and_then(|v| v.as_int()) {
            if id > 0 && id <= 255 {
                hs.ut_pex = Some(id as u8);
            }
        }
    }
    if let Some(sz) = val.dict_get(b"metadata_size").and_then(|v| v.as_int()) {
        if sz >= 0 {
            hs.metadata_size = Some(sz as u64);
        }
    }
    if let Some(reqq) = val.dict_get(b"reqq").and_then(|v| v.as_int()) {
        if reqq > 0 && reqq <= 4096 {
            hs.reqq = Some(reqq as usize);
        }
    }
    Ok(hs)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MetadataMsg {
    Request {
        piece: u32,
    },
    Data {
        piece: u32,
        total_size: usize,
        data: Vec<u8>,
    },
    Reject {
        piece: u32,
    },
}

pub fn build_metadata_request(piece: u32) -> Vec<u8> {
    let d = BVal::Dict(vec![
        (b"msg_type".as_slice(), BVal::Int(0)),
        (b"piece".as_slice(), BVal::Int(piece as i64)),
    ]);
    encode_bencode(&d)
}

pub fn parse_metadata_msg(payload: &[u8]) -> Result<MetadataMsg, String> {
    let (header, dict_end) = parse_bencode(payload)?;
    let msg_type = header
        .dict_get(b"msg_type")
        .and_then(|v| v.as_int())
        .ok_or_else(|| String::from("ut_metadata missing msg_type"))?;
    let piece = header
        .dict_get(b"piece")
        .and_then(|v| v.as_int())
        .filter(|&p| p >= 0)
        .ok_or_else(|| String::from("ut_metadata missing piece"))? as u32;
    match msg_type {
        0 => Ok(MetadataMsg::Request { piece }),
        1 => {
            let total_size = header
                .dict_get(b"total_size")
                .and_then(|v| v.as_int())
                .filter(|&s| s >= 0)
                .ok_or_else(|| String::from("ut_metadata missing total_size"))?
                as usize;
            Ok(MetadataMsg::Data {
                piece,
                total_size,
                data: payload[dict_end..].to_vec(),
            })
        }
        2 => Ok(MetadataMsg::Reject { piece }),
        other => Err(format!("ut_metadata unknown msg_type={other}")),
    }
}

pub fn fetch_metadata_from_peers(
    info_hash: [u8; 20],
    peer_id: [u8; 20],
    peers: &[PeerAddr],
    cancel: &AtomicBool,
) -> Result<Vec<u8>, String> {
    if peers.is_empty() {
        return Err(String::from("no peers available for metadata fetch"));
    }
    let peer_list = Arc::new(peers.to_vec());
    let next_idx = Arc::new(Mutex::new(0usize));
    let done = Arc::new(AtomicBool::new(false));
    let result: Arc<Mutex<Option<Vec<u8>>>> = Arc::new(Mutex::new(None));
    let last_err: Arc<Mutex<String>> = Arc::new(Mutex::new(String::from("failed to fetch metadata")));
    let active = Arc::new(core::sync::atomic::AtomicUsize::new(0));

    let num_workers = peer_list.len().min(16);
    let mut handles = Vec::with_capacity(num_workers);
    for _ in 0..num_workers {
        let peers_ref = Arc::clone(&peer_list);
        let idx_ref = Arc::clone(&next_idx);
        let done_ref = Arc::clone(&done);
        let result_ref = Arc::clone(&result);
        let err_ref = Arc::clone(&last_err);
        let active_ref = Arc::clone(&active);
        active_ref.fetch_add(1, Ordering::AcqRel);
        match spawn_thread(move || {
            loop {
                if done_ref.load(Ordering::Relaxed) {
                    break;
                }
                let addr = {
                    let mut idx = idx_ref.lock();
                    if *idx >= peers_ref.len() {
                        break;
                    }
                    let a = peers_ref[*idx];
                    *idx += 1;
                    a
                };
                match fetch_metadata_single_peer(info_hash, peer_id, &addr, &done_ref) {
                    Ok(meta) => {
                        let mut slot = result_ref.lock();
                        if slot.is_none() {
                            *slot = Some(meta);
                        }
                        done_ref.store(true, Ordering::Release);
                        break;
                    }
                    Err(e) => {
                        *err_ref.lock() = e;
                    }
                }
            }
            active_ref.fetch_sub(1, Ordering::AcqRel);
        }) {
            Ok(h) => handles.push(h),
            Err(_) => {
                active.fetch_sub(1, Ordering::AcqRel);
            }
        }
    }

    loop {
        if cancel.load(Ordering::Relaxed) {
            done.store(true, Ordering::Release);
            break;
        }
        if done.load(Ordering::Acquire) {
            break;
        }
        if active.load(Ordering::Acquire) == 0 {
            break;
        }
        crate::sys::sleep_ms(25);
    }

    for h in handles {
        h.join();
    }

    if cancel.load(Ordering::Relaxed) {
        return Err(String::from("canceled"));
    }
    if let Some(meta) = result.lock().take() {
        return Ok(meta);
    }
    let err = last_err.lock().clone();
    Err(err)
}

fn fetch_metadata_single_peer(
    info_hash: [u8; 20],
    peer_id: [u8; 20],
    addr: &PeerAddr,
    cancel: &AtomicBool,
) -> Result<Vec<u8>, String> {
    let mut conn = PeerConn::connect(addr, 5_000)?;
    conn.set_io_timeouts(8_000, 8_000);
    let remote_hs = conn.perform_handshake(info_hash, peer_id)?;
    if !remote_hs.supports_ext() {
        return Err(String::from("peer lacks BEP-10"));
    }
    conn.send_msg(&PeerMsg::Extended {
        ext_id: EXT_ID_HANDSHAKE,
        payload: build_ext_handshake(LOCAL_UT_METADATA_ID, LOCAL_UT_PEX_ID, None),
    })?;

    let mut total_size = 0usize;
    let mut num_pieces = 0usize;
    let mut received: Vec<bool> = Vec::new();
    let mut metadata_buf: Vec<u8> = Vec::new();
    let mut requested = false;

    for _ in 0..512 {
        if cancel.load(Ordering::Relaxed) {
            return Err(String::from("canceled"));
        }
        match conn.recv_msg()? {
            PeerMsg::Extended { ext_id, payload } if ext_id == EXT_ID_HANDSHAKE => {
                let hs = parse_ext_handshake(&payload)?;
                let ut_id = hs
                    .ut_metadata
                    .ok_or_else(|| String::from("peer lacks ut_metadata"))?;
                let sz = hs
                    .metadata_size
                    .ok_or_else(|| String::from("missing metadata_size"))?
                    as usize;
                if sz == 0 || sz > MAX_METADATA_SIZE {
                    return Err(format!("invalid metadata_size {sz}"));
                }
                total_size = sz;
                num_pieces = (sz + METADATA_PIECE_SIZE - 1) / METADATA_PIECE_SIZE;
                received = vec![false; num_pieces];
                metadata_buf = vec![0u8; sz];
                if !requested {
                    for p in 0..num_pieces {
                        conn.send_msg(&PeerMsg::Extended {
                            ext_id: ut_id,
                            payload: build_metadata_request(p as u32),
                        })?;
                    }
                    requested = true;
                }
            }
            PeerMsg::Extended { ext_id, payload } if ext_id == LOCAL_UT_METADATA_ID => {
                match parse_metadata_msg(&payload)? {
                    MetadataMsg::Data {
                        piece,
                        total_size: msg_total,
                        data,
                    } => {
                        let p = piece as usize;
                        if num_pieces == 0 || p >= num_pieces || msg_total != total_size {
                            return Err(String::from("ut_metadata bounds mismatch"));
                        }
                        let off = p * METADATA_PIECE_SIZE;
                        let exp = METADATA_PIECE_SIZE.min(total_size - off);
                        if data.len() != exp {
                            return Err(String::from("ut_metadata piece len mismatch"));
                        }
                        metadata_buf[off..off + exp].copy_from_slice(&data);
                        received[p] = true;
                        if received.iter().all(|&d| d) {
                            if sha1(&metadata_buf) != info_hash {
                                return Err(String::from("ut_metadata SHA-1 mismatch"));
                            }
                            return Ok(metadata_buf);
                        }
                    }
                    MetadataMsg::Reject { piece } => {
                        return Err(format!("peer rejected metadata piece {piece}"));
                    }
                    MetadataMsg::Request { .. } => {}
                }
            }
            _ => {}
        }
    }
    Err(String::from("ut_metadata timeout"))
}

pub fn parse_ut_pex(payload: &[u8]) -> Result<Vec<PeerAddr>, String> {
    let (val, _) = parse_bencode(payload)?;
    let mut out = Vec::new();
    if let Some(added) = val.dict_get(b"added").and_then(|v| v.as_bytes()) {
        out.extend(parse_compact_peers(added));
    }
    if let Some(added6) = val.dict_get(b"added6").and_then(|v| v.as_bytes()) {
        out.extend(parse_compact_peers6(added6));
    }
    Ok(out)
}

/// Clean-room RC4 drop-1024 cipher helper for MSE/PE obfuscation.
pub struct Rc4State {
    s: [u8; 256],
    i: u8,
    j: u8,
}

impl Rc4State {
    pub fn new(key: &[u8]) -> Self {
        let mut st = Self::new_raw(key);
        for _ in 0..1024 {
            let _ = st.next_byte();
        }
        st
    }

    pub fn new_raw(key: &[u8]) -> Self {
        let mut s = [0u8; 256];
        for (idx, slot) in s.iter_mut().enumerate() {
            *slot = idx as u8;
        }
        let mut j = 0u8;
        for i in 0..256 {
            j = j.wrapping_add(s[i]).wrapping_add(key[i % key.len()]);
            s.swap(i, j as usize);
        }
        Self { s, i: 0, j: 0 }
    }

    #[inline]
    pub fn next_byte(&mut self) -> u8 {
        self.i = self.i.wrapping_add(1);
        self.j = self.j.wrapping_add(self.s[self.i as usize]);
        self.s.swap(self.i as usize, self.j as usize);
        let idx = self.s[self.i as usize].wrapping_add(self.s[self.j as usize]);
        self.s[idx as usize]
    }

    #[inline]
    pub fn apply(&mut self, data: &mut [u8]) {
        for b in data.iter_mut() {
            *b ^= self.next_byte();
        }
    }
}
