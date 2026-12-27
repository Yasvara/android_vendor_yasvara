// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Pure `#![no_std]` BitTorrent Piece & 16 KiB Block Pipeline Scheduler,
//! rarest-first piece selection, block-level endgame with CANCEL coordination,
//! hardware SHA-1 piece verification, multi-file `pwrite64` storage, and swarm orchestrator.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::bencode::{MagnetUri, TorrentMeta};
use crate::dht::DhtClient;
use crate::http::{DownloadOutcome, DownloadProgress};
use crate::peer::{
    build_ext_handshake_with_mode, fetch_metadata_from_peers, parse_ext_handshake, parse_ut_pex,
    AdaptivePipeline, PeerConn, PeerMsg, PeerUploadGuard, PipelineConfig, TransferMode,
    EXT_ID_HANDSHAKE, LOCAL_UT_METADATA_ID, LOCAL_UT_PEX_ID,
};
use crate::simd::{
    bitfield_apply_availability_delta, bitfield_count_needed, bitfield_has_any_needed,
};
use crate::sys::{file_size, mkdir_p, monotonic_ms, sleep_ms, spawn_thread, Mutex, RawFile};
use crate::tls::{rand_bytes, sha1};
use crate::tracker::{announce_all, AnnounceParams, PeerAddr};

pub const BLOCK_SIZE: u32 = 16 * 1024;
pub const DEFAULT_MAX_ACTIVE_PIECES: usize = 64;
pub const DEFAULT_MAX_BLOCK_RETRIES: u32 = 8;
pub const DEFAULT_MAX_ENDGAME_DUPLICATES: usize = 4;

pub type PeerId = u64;

pub enum TorrentSource {
    Meta(TorrentMeta),
    Magnet(MagnetUri),
}

/// Unique identifier for a 16 KiB (or tail) block within a piece.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct BlockKey {
    pub piece: usize,
    pub offset: u32,
    pub length: u32,
}

/// Per-peer in-flight block request metadata.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InFlightBlock {
    pub key: BlockKey,
    pub peer_id: PeerId,
    pub requested_at_ms: u64,
    pub retries: u32,
}

/// Outcome of submitting an incoming `PeerMsg::Piece` block to `PieceScheduler`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BlockAcceptResult {
    /// Block was newly accepted into an active piece (piece not yet complete).
    Accepted {
        block_len: usize,
        rtt_ms: Option<u64>,
        cancel_targets: Vec<(PeerId, BlockKey)>,
    },
    /// Final missing block of a piece arrived; caller MUST verify SHA-1 and write to disk
    /// outside the scheduler lock, then call `finish_verified_piece` or `fail_verified_piece`.
    PieceReady {
        piece_idx: usize,
        data: Vec<u8>,
        block_len: usize,
        rtt_ms: Option<u64>,
        cancel_targets: Vec<(PeerId, BlockKey)>,
    },
    /// Late or duplicate block for an already-received, verifying, or completed block/piece.
    /// Guaranteed not to corrupt buffers or double-count completion.
    DuplicateIgnored { rtt_ms: Option<u64> },
    /// Out-of-bounds, unaligned, or mismatched-length block.
    InvalidBlock,
}

struct ActivePiece {
    buf: Vec<u8>,
    received: Vec<bool>,
    received_count: usize,
    num_blocks: usize,
}

impl ActivePiece {
    fn new(piece_size: usize) -> Self {
        let num_blocks = blocks_in_piece(piece_size);
        Self {
            buf: vec![0u8; piece_size],
            received: vec![false; num_blocks],
            received_count: 0,
            num_blocks,
        }
    }
}

#[inline]
pub fn blocks_in_piece(piece_size: usize) -> usize {
    if piece_size == 0 {
        0
    } else {
        (piece_size + BLOCK_SIZE as usize - 1) / BLOCK_SIZE as usize
    }
}

/// Normalize a remote peer's bitfield to exact `ceil(num_pieces / 8)` length
/// and mask off any spare trailing bits beyond `num_pieces`.
/// Safely handles truncated, empty, and oversized/malformed bitfields.
pub fn normalize_bitfield(raw: &[u8], num_pieces: usize) -> Vec<u8> {
    let need_bytes = (num_pieces + 7) / 8;
    let mut out = vec![0u8; need_bytes];
    let copy_len = raw.len().min(need_bytes);
    out[..copy_len].copy_from_slice(&raw[..copy_len]);
    let rem = num_pieces % 8;
    if rem != 0 && !out.is_empty() {
        let mask = !((1u8 << (8 - rem)) - 1);
        if let Some(last) = out.last_mut() {
            *last &= mask;
        }
    }
    out
}

pub struct PieceScheduler {
    pub num_pieces: usize,
    pub piece_length: u64,
    pub total_length: u64,
    pub completed: Vec<bool>,
    pub in_progress: Vec<bool>,
    pub availability: Vec<u32>,
    pub completed_count: usize,

    completed_bf: Vec<u8>,
    verifying: Vec<bool>,
    peers: BTreeMap<PeerId, Vec<u8>>,
    active_pieces: BTreeMap<usize, ActivePiece>,
    /// Keyed by `(piece, offset, peer_id)` so duplicate endgame requests are tracked independently per peer.
    in_flight: BTreeMap<(usize, u32, PeerId), InFlightBlock>,
    /// Cumulative timeout/retry counts per `(piece, block_idx)`.
    block_retries: BTreeMap<(usize, usize), u32>,
    /// Per-peer timeout counts per `(peer_id, piece, block_idx)` to steer retries to other peers.
    peer_block_failures: BTreeMap<(PeerId, usize, usize), u32>,
    /// Pending `CANCEL` blocks to emit per peer after another peer wins an endgame race.
    pending_cancels: BTreeMap<PeerId, Vec<BlockKey>>,
    /// Deterministic rotating cursor to prevent starvation among equal-rarity pieces.
    tie_cursor: usize,
    max_active_pieces: usize,
    max_block_retries: u32,
    max_endgame_duplicates: usize,
    canceled: bool,
    next_anon_peer_id: PeerId,
}

impl PieceScheduler {
    pub fn new(meta: &TorrentMeta) -> Self {
        let n = meta.pieces.len();
        let bf_bytes = (n + 7) / 8;
        Self {
            num_pieces: n,
            piece_length: meta.piece_length,
            total_length: meta.total_length,
            completed: vec![false; n],
            in_progress: vec![false; n],
            availability: vec![0; n],
            completed_count: 0,
            completed_bf: vec![0u8; bf_bytes],
            verifying: vec![false; n],
            peers: BTreeMap::new(),
            active_pieces: BTreeMap::new(),
            in_flight: BTreeMap::new(),
            block_retries: BTreeMap::new(),
            peer_block_failures: BTreeMap::new(),
            pending_cancels: BTreeMap::new(),
            tie_cursor: 0,
            max_active_pieces: DEFAULT_MAX_ACTIVE_PIECES,
            max_block_retries: DEFAULT_MAX_BLOCK_RETRIES,
            max_endgame_duplicates: DEFAULT_MAX_ENDGAME_DUPLICATES,
            canceled: false,
            next_anon_peer_id: 1u64 << 62,
        }
    }

    pub fn set_max_active_pieces(&mut self, max_active: usize) {
        self.max_active_pieces = max_active.max(1);
    }

    pub fn set_max_block_retries(&mut self, max_retries: u32) {
        self.max_block_retries = max_retries.max(1);
    }

    #[inline]
    pub fn is_verifying(&self, idx: usize) -> bool {
        self.verifying.get(idx).copied().unwrap_or(false)
    }

    #[inline]
    pub fn active_piece_count(&self) -> usize {
        self.active_pieces.len()
    }

    /// Count how many incomplete pieces `peer_id` possesses using the SIMD-accelerated bitfield kernel.
    pub fn peer_needed_piece_count(&self, peer_id: PeerId) -> usize {
        match self.peers.get(&peer_id) {
            Some(bf) => bitfield_count_needed(bf, &self.completed_bf),
            None => 0,
        }
    }

    pub fn piece_size(&self, idx: usize) -> usize {
        if idx >= self.num_pieces {
            return 0;
        }
        let start = (idx as u64).saturating_mul(self.piece_length);
        let rem = self.total_length.saturating_sub(start);
        rem.min(self.piece_length) as usize
    }

    pub fn block_length(&self, piece_idx: usize, offset: u32) -> Option<u32> {
        let psz = self.piece_size(piece_idx);
        let off = offset as usize;
        if psz == 0 || off >= psz || (offset % BLOCK_SIZE) != 0 {
            return None;
        }
        Some((BLOCK_SIZE as usize).min(psz - off) as u32)
    }

    pub fn is_done(&self) -> bool {
        self.completed_count >= self.num_pieces
    }

    pub fn is_canceled(&self) -> bool {
        self.canceled
    }

    /// Cancel scheduling and exit endgame cleanly, clearing all in-flight and cancel queues.
    pub fn cancel(&mut self) {
        self.canceled = true;
        self.in_flight.clear();
        self.pending_cancels.clear();
        self.active_pieces.clear();
        for p in &mut self.in_progress {
            *p = false;
        }
    }

    /// True block-level endgame predicate:
    /// active ONLY when the download is neither completed nor canceled, there is at least one
    /// remaining schedulable block in flight, and EVERY remaining unreceived, non-exhausted block
    /// across all available incomplete non-verifying pieces already has at least one in-flight request.
    pub fn is_endgame(&self) -> bool {
        if self.canceled || self.is_done() {
            return false;
        }
        let mut available_in_flight = 0usize;
        for idx in 0..self.num_pieces {
            if self.completed[idx] || self.verifying[idx] || self.availability[idx] == 0 {
                continue;
            }
            let nblocks = blocks_in_piece(self.piece_size(idx));
            if nblocks == 0 {
                continue;
            }
            match self.active_pieces.get(&idx) {
                None => {
                    // Check if at least one block in this piece is still eligible (not retry-exhausted).
                    let has_eligible = (0..nblocks)
                        .any(|b| self.block_retry_count_by_idx(idx, b) < self.max_block_retries);
                    if has_eligible {
                        return false;
                    }
                }
                Some(ap) => {
                    for b in 0..ap.num_blocks {
                        if ap.received[b] {
                            continue;
                        }
                        if self.block_retry_count_by_idx(idx, b) >= self.max_block_retries {
                            continue;
                        }
                        let off = (b as u32) * BLOCK_SIZE;
                        if self.has_any_in_flight(idx, off) {
                            available_in_flight += 1;
                        } else {
                            // At least one remaining available block is still unrequested.
                            return false;
                        }
                    }
                }
            }
        }
        available_in_flight > 0
    }

    /// Register a peer with an empty bitfield (idempotent).
    pub fn register_peer(&mut self, peer_id: PeerId) {
        let need_bytes = (self.num_pieces + 7) / 8;
        self.peers
            .entry(peer_id)
            .or_insert_with(|| vec![0u8; need_bytes]);
    }

    /// Replace/update a peer's bitfield with exact availability histogram accounting
    /// using the SIMD-accelerated availability delta kernel.
    /// Malformed, truncated, or oversized bitfields are safely normalized.
    pub fn set_peer_bitfield(&mut self, peer_id: PeerId, raw_bitfield: &[u8]) {
        let new_bf = normalize_bitfield(raw_bitfield, self.num_pieces);
        let old_slice = self
            .peers
            .get(&peer_id)
            .map(|v| v.as_slice())
            .unwrap_or(&[]);
        bitfield_apply_availability_delta(
            old_slice,
            &new_bf,
            self.num_pieces,
            &mut self.availability,
        );
        self.peers.insert(peer_id, new_bf);
    }

    /// Record a `Have(piece_idx)` from `peer_id` without double-counting duplicates.
    pub fn set_peer_have(&mut self, peer_id: PeerId, piece_idx: usize) {
        if piece_idx >= self.num_pieces {
            return;
        }
        let need_bytes = (self.num_pieces + 7) / 8;
        let bf = self
            .peers
            .entry(peer_id)
            .or_insert_with(|| vec![0u8; need_bytes]);
        if !peer_has_piece(bf, piece_idx) {
            set_peer_piece(bf, piece_idx);
            self.availability[piece_idx] = self.availability[piece_idx].saturating_add(1);
        }
    }

    /// Remove a disconnected peer: decrement its pieces from `availability`,
    /// clear its pending cancels and per-peer failure history, and release all its in-flight requests.
    pub fn remove_peer(&mut self, peer_id: PeerId) -> Vec<BlockKey> {
        if let Some(old_bf) = self.peers.remove(&peer_id) {
            bitfield_apply_availability_delta(
                &old_bf,
                &[],
                self.num_pieces,
                &mut self.availability,
            );
        }
        self.pending_cancels.remove(&peer_id);
        let fail_keys: Vec<(PeerId, usize, usize)> = self
            .peer_block_failures
            .keys()
            .copied()
            .filter(|&(pid, _, _)| pid == peer_id)
            .collect();
        for k in fail_keys {
            self.peer_block_failures.remove(&k);
        }
        self.release_peer_requests(peer_id)
    }

    /// Release all in-flight block requests held by `peer_id` (e.g. on Choke or disconnect)
    /// while keeping the peer's bitfield availability if still connected.
    pub fn release_peer_requests(&mut self, peer_id: PeerId) -> Vec<BlockKey> {
        let keys_to_remove: Vec<(usize, u32, PeerId)> = self
            .in_flight
            .keys()
            .copied()
            .filter(|&(_, _, pid)| pid == peer_id)
            .collect();
        let mut released = Vec::with_capacity(keys_to_remove.len());
        for k in keys_to_remove {
            if let Some(req) = self.in_flight.remove(&k) {
                released.push(req.key);
                self.refresh_piece_in_progress(req.key.piece);
            }
        }
        released
    }

    /// Legacy convenience helper: register an anonymous peer with the given bitfield.
    pub fn add_peer_bitfield(&mut self, bitfield: &[u8]) {
        let pid = self.next_anon_peer_id;
        self.next_anon_peer_id = self.next_anon_peer_id.wrapping_add(1);
        self.set_peer_bitfield(pid, bitfield);
    }

    /// Legacy convenience helper: increment availability for a piece.
    pub fn add_peer_have(&mut self, idx: usize) {
        if idx < self.num_pieces {
            self.availability[idx] = self.availability[idx].saturating_add(1);
        }
    }

    /// Select the rarest eligible piece for a peer bitfield (legacy piece-level helper,
    /// hardened with `availability > 0` check and starvation-free deterministic tie-breaking).
    pub fn pick_next(&mut self, peer_bitfield: &[u8]) -> Option<usize> {
        if self.canceled || self.is_done() || self.num_pieces == 0 {
            return None;
        }
        if !bitfield_has_any_needed(peer_bitfield, &self.completed_bf) {
            return None;
        }
        let endgame = self.is_endgame();
        let best = self.pick_rarest_piece_index(peer_bitfield, |s, idx| {
            !s.completed[idx] && !s.verifying[idx] && (endgame || !s.in_progress[idx])
        });
        if let Some(idx) = best {
            self.in_progress[idx] = true;
            self.tie_cursor = (idx + 1) % self.num_pieces;
            Some(idx)
        } else {
            None
        }
    }

    /// Evict a single orphaned active partial piece (zero active in-flight requests, never
    /// completed or verifying) to free a slot when `active_pieces.len() >= max_active_pieces`.
    /// Strictly prefers pieces with `availability == 0` (no connected peer has them) and fewest
    /// received blocks so active work is preserved and scheduler exhaustion cannot deadlock.
    fn evict_orphaned_active_piece(&mut self, requesting_peer_bf: &[u8]) -> Option<usize> {
        let mut best_zero_avail: Option<(usize, usize)> = None; // (received_count, piece_idx)
        let mut best_unowned_idle: Option<(usize, usize)> = None; // (received_count, piece_idx)

        for (&piece_idx, ap) in &self.active_pieces {
            if self.completed[piece_idx]
                || self.verifying[piece_idx]
                || self.has_any_piece_in_flight(piece_idx)
            {
                continue;
            }
            if self.availability[piece_idx] == 0 {
                if best_zero_avail.is_none_or(|(rc, _)| ap.received_count < rc) {
                    best_zero_avail = Some((ap.received_count, piece_idx));
                }
            } else if !peer_has_piece(requesting_peer_bf, piece_idx) {
                if best_unowned_idle.is_none_or(|(rc, _)| ap.received_count < rc) {
                    best_unowned_idle = Some((ap.received_count, piece_idx));
                }
            }
        }

        let victim = best_zero_avail
            .or(best_unowned_idle)
            .map(|(_, piece_idx)| piece_idx)?;
        self.active_pieces.remove(&victim);
        self.in_progress[victim] = false;
        Some(victim)
    }

    /// Request the next 16 KiB block for `peer_id` at monotonic timestamp `now_ms`.
    /// Normal mode prefers unrequested blocks on active pieces (rarest-first), then activates
    /// a new rarest-first piece (evicting orphaned zero-in-flight partial pieces if needed).
    /// Enforces `max_block_retries` so permanently failing blocks do not churn indefinitely.
    /// Only when `is_endgame()` is true does it issue duplicate block requests to other eligible
    /// peers, tracked independently per peer.
    pub fn request_next_block(&mut self, peer_id: PeerId, now_ms: u64) -> Option<InFlightBlock> {
        if self.canceled || self.is_done() || self.num_pieces == 0 {
            return None;
        }
        let peer_bf = self.peers.get(&peer_id)?.clone();

        // Fast SIMD early-out: if this peer has no pieces we still need, skip scanning.
        if !bitfield_has_any_needed(&peer_bf, &self.completed_bf) {
            return None;
        }

        // 1. Prefer unrequested blocks from already-active pieces that this peer has (rarest-first).
        let mut active_candidate: Option<(usize, u32, usize)> = None; // (piece, avail, block_idx)
        for (&piece_idx, ap) in &self.active_pieces {
            if self.completed[piece_idx]
                || self.verifying[piece_idx]
                || self.availability[piece_idx] == 0
                || !peer_has_piece(&peer_bf, piece_idx)
            {
                continue;
            }
            if let Some(b_idx) = self.first_unrequested_block_for_peer(peer_id, piece_idx, ap) {
                let avail = self.availability[piece_idx];
                let better = match active_candidate {
                    None => true,
                    Some((best_p, best_a, _)) => {
                        avail < best_a
                            || (avail == best_a
                                && self.rotated_rank(piece_idx) < self.rotated_rank(best_p))
                    }
                };
                if better {
                    active_candidate = Some((piece_idx, avail, b_idx));
                }
            }
        }
        if let Some((piece_idx, _, b_idx)) = active_candidate {
            return self.assign_block(peer_id, piece_idx, b_idx, now_ms);
        }

        // 2. Activate a new rarest-first piece (reclaiming an orphaned zero-in-flight piece if at cap).
        let next_piece = self.pick_rarest_piece_index(&peer_bf, |s, idx| {
            if s.completed[idx] || s.verifying[idx] || s.active_pieces.contains_key(&idx) {
                return false;
            }
            let nblocks = blocks_in_piece(s.piece_size(idx));
            (0..nblocks).any(|b| s.block_retry_count_by_idx(idx, b) < s.max_block_retries)
        });
        if let Some(piece_idx) = next_piece {
            if self.active_pieces.len() >= self.max_active_pieces {
                let _ = self.evict_orphaned_active_piece(&peer_bf);
            }
            if self.active_pieces.len() < self.max_active_pieces {
                let psz = self.piece_size(piece_idx);
                if psz > 0 {
                    let ap = ActivePiece::new(psz);
                    if let Some(first_b) =
                        self.first_unrequested_block_for_peer(peer_id, piece_idx, &ap)
                    {
                        self.active_pieces.insert(piece_idx, ap);
                        self.in_progress[piece_idx] = true;
                        self.tie_cursor = (piece_idx + 1) % self.num_pieces;
                        return self.assign_block(peer_id, piece_idx, first_b, now_ms);
                    }
                }
            }
        }

        // 3. Block-level endgame: only when all remaining schedulable blocks are already requested.
        if self.is_endgame() {
            let mut best_dup: Option<(usize, usize, usize)> = None; // (dup_count, piece_idx, block_idx)
            for (&piece_idx, ap) in &self.active_pieces {
                if self.completed[piece_idx]
                    || self.verifying[piece_idx]
                    || !peer_has_piece(&peer_bf, piece_idx)
                {
                    continue;
                }
                for b_idx in 0..ap.num_blocks {
                    if ap.received[b_idx] {
                        continue;
                    }
                    if self.block_retry_count_by_idx(piece_idx, b_idx) >= self.max_block_retries {
                        continue;
                    }
                    let off = (b_idx as u32) * BLOCK_SIZE;
                    if self.in_flight.contains_key(&(piece_idx, off, peer_id)) {
                        continue;
                    }
                    let dup_count = self.count_in_flight(piece_idx, off);
                    if dup_count == 0 || dup_count >= self.max_endgame_duplicates {
                        continue;
                    }
                    let better = match best_dup {
                        None => true,
                        Some((best_d, best_p, best_b)) => {
                            (dup_count, piece_idx, b_idx) < (best_d, best_p, best_b)
                        }
                    };
                    if better {
                        best_dup = Some((dup_count, piece_idx, b_idx));
                    }
                }
            }
            if let Some((_, piece_idx, b_idx)) = best_dup {
                return self.assign_block(peer_id, piece_idx, b_idx, now_ms);
            }
        }

        None
    }

    /// Submit a received block from `peer_id` at monotonic timestamp `now_ms`.
    /// Safely ignores late/duplicate responses without corrupting piece buffers or double-counting.
    /// On the first valid arrival of a block in endgame, removes and queues `CANCEL` notifications
    /// for all other peers that still have that block outstanding.
    pub fn on_block_received(
        &mut self,
        peer_id: PeerId,
        piece_idx: usize,
        offset: u32,
        data: &[u8],
        now_ms: u64,
    ) -> BlockAcceptResult {
        let Some(expected_len) = self.block_length(piece_idx, offset) else {
            return BlockAcceptResult::InvalidBlock;
        };
        if data.len() != expected_len as usize {
            return BlockAcceptResult::InvalidBlock;
        }

        let rtt_ms = self
            .in_flight
            .remove(&(piece_idx, offset, peer_id))
            .map(|req| now_ms.saturating_sub(req.requested_at_ms));

        if self.canceled || self.completed[piece_idx] || self.verifying[piece_idx] {
            return BlockAcceptResult::DuplicateIgnored { rtt_ms };
        }

        let b_idx = (offset / BLOCK_SIZE) as usize;
        let Some(ap) = self.active_pieces.get_mut(&piece_idx) else {
            return BlockAcceptResult::DuplicateIgnored { rtt_ms };
        };
        if b_idx >= ap.num_blocks || ap.received[b_idx] {
            return BlockAcceptResult::DuplicateIgnored { rtt_ms };
        }

        let off = offset as usize;
        ap.buf[off..off + data.len()].copy_from_slice(data);
        ap.received[b_idx] = true;
        ap.received_count += 1;
        let piece_done = ap.received_count == ap.num_blocks;

        // Collect and remove any duplicate in-flight requests for this block on OTHER peers.
        let other_keys: Vec<(usize, u32, PeerId)> = self
            .in_flight
            .keys()
            .copied()
            .filter(|&(p, o, pid)| p == piece_idx && o == offset && pid != peer_id)
            .collect();
        let mut cancel_targets = Vec::with_capacity(other_keys.len());
        for k in other_keys {
            if let Some(req) = self.in_flight.remove(&k) {
                cancel_targets.push((req.peer_id, req.key));
                self.pending_cancels
                    .entry(req.peer_id)
                    .or_default()
                    .push(req.key);
            }
        }

        if piece_done {
            let finished = self.active_pieces.remove(&piece_idx).unwrap();
            self.verifying[piece_idx] = true;
            self.in_progress[piece_idx] = false;
            BlockAcceptResult::PieceReady {
                piece_idx,
                data: finished.buf,
                block_len: data.len(),
                rtt_ms,
                cancel_targets,
            }
        } else {
            BlockAcceptResult::Accepted {
                block_len: data.len(),
                rtt_ms,
                cancel_targets,
            }
        }
    }

    /// Drain pending `CANCEL` block keys queued for `peer_id`.
    pub fn drain_pending_cancels(&mut self, peer_id: PeerId) -> Vec<BlockKey> {
        self.pending_cancels.remove(&peer_id).unwrap_or_default()
    }

    /// Reap timed-out in-flight requests for `peer_id` at monotonic time `now_ms`.
    /// Removed requests immediately become eligible for reassignment to another peer
    /// (up to `max_block_retries`).
    pub fn reap_timed_out_requests(
        &mut self,
        peer_id: PeerId,
        now_ms: u64,
        timeout_ms: u64,
    ) -> Vec<InFlightBlock> {
        let expired_keys: Vec<(usize, u32, PeerId)> = self
            .in_flight
            .iter()
            .filter(|(&(_, _, pid), req)| {
                pid == peer_id && now_ms.saturating_sub(req.requested_at_ms) >= timeout_ms
            })
            .map(|(&k, _)| k)
            .collect();

        let mut timed_out = Vec::with_capacity(expired_keys.len());
        for k in expired_keys {
            if let Some(req) = self.in_flight.remove(&k) {
                let b_idx = (req.key.offset / BLOCK_SIZE) as usize;
                let entry = self
                    .block_retries
                    .entry((req.key.piece, b_idx))
                    .or_insert(0);
                *entry = entry.saturating_add(1);
                let pf = self
                    .peer_block_failures
                    .entry((peer_id, req.key.piece, b_idx))
                    .or_insert(0);
                *pf = pf.saturating_add(1);
                self.refresh_piece_in_progress(req.key.piece);
                timed_out.push(req);
            }
        }
        timed_out
    }

    /// Number of currently in-flight block requests for `peer_id`.
    pub fn in_flight_count_for_peer(&self, peer_id: PeerId) -> usize {
        self.in_flight
            .keys()
            .filter(|&&(_, _, pid)| pid == peer_id)
            .count()
    }

    /// Total number of in-flight block requests across all peers.
    pub fn total_in_flight(&self) -> usize {
        self.in_flight.len()
    }

    #[inline]
    fn block_retry_count_by_idx(&self, piece_idx: usize, b_idx: usize) -> u32 {
        self.block_retries
            .get(&(piece_idx, b_idx))
            .copied()
            .unwrap_or(0)
    }

    /// Retry count observed so far for `(piece_idx, offset)`.
    pub fn block_retry_count(&self, piece_idx: usize, offset: u32) -> u32 {
        let b_idx = (offset / BLOCK_SIZE) as usize;
        self.block_retry_count_by_idx(piece_idx, b_idx)
    }

    /// Returns `true` if `(piece_idx, offset)` has reached or exceeded `max_block_retries`.
    pub fn is_block_retry_exhausted(&self, piece_idx: usize, offset: u32) -> bool {
        self.block_retry_count(piece_idx, offset) >= self.max_block_retries
    }

    /// Finalize a piece after SHA-1 verification and disk write succeed (outside lock).
    /// Returns `true` if transitioned to completed for the first time.
    pub fn finish_verified_piece(&mut self, idx: usize) -> bool {
        if idx >= self.num_pieces {
            return false;
        }
        self.verifying[idx] = false;
        self.mark_completed(idx)
    }

    /// Release a piece after SHA-1 verification or disk write fails so it can be re-downloaded.
    /// Defensively clears any stale in-flight entries for `idx`.
    pub fn fail_verified_piece(&mut self, idx: usize) {
        if idx < self.num_pieces && !self.completed[idx] {
            self.verifying[idx] = false;
            self.in_progress[idx] = false;
            self.active_pieces.remove(&idx);
            let stale: Vec<(usize, u32, PeerId)> = self
                .in_flight
                .keys()
                .copied()
                .filter(|&(p, _, _)| p == idx)
                .collect();
            for k in stale {
                self.in_flight.remove(&k);
            }
        }
    }

    pub fn release_piece(&mut self, idx: usize) {
        self.fail_verified_piece(idx);
    }

    pub fn mark_completed(&mut self, idx: usize) -> bool {
        if idx < self.num_pieces && !self.completed[idx] {
            self.completed[idx] = true;
            set_peer_piece(&mut self.completed_bf, idx);
            self.in_progress[idx] = false;
            self.verifying[idx] = false;
            self.active_pieces.remove(&idx);
            let stale: Vec<(usize, u32, PeerId)> = self
                .in_flight
                .keys()
                .copied()
                .filter(|&(p, _, _)| p == idx)
                .collect();
            for k in stale {
                self.in_flight.remove(&k);
            }
            let retry_keys: Vec<(usize, usize)> = self
                .block_retries
                .keys()
                .copied()
                .filter(|&(p, _)| p == idx)
                .collect();
            for k in retry_keys {
                self.block_retries.remove(&k);
            }
            self.completed_count += 1;
            if self.is_done() {
                self.pending_cancels.clear();
            }
            true
        } else {
            false
        }
    }

    fn rotated_rank(&self, idx: usize) -> usize {
        if self.num_pieces == 0 {
            0
        } else {
            (idx + self.num_pieces - (self.tie_cursor % self.num_pieces)) % self.num_pieces
        }
    }

    fn pick_rarest_piece_index<F>(&self, peer_bitfield: &[u8], eligible: F) -> Option<usize>
    where
        F: Fn(&Self, usize) -> bool,
    {
        let mut best: Option<(usize, u32)> = None;
        for step in 0..self.num_pieces {
            let idx = (self.tie_cursor + step) % self.num_pieces;
            if !eligible(self, idx) {
                continue;
            }
            let avail = self.availability[idx];
            if avail == 0 || !peer_has_piece(peer_bitfield, idx) {
                continue;
            }
            if best.is_none_or(|(_, b_avail)| avail < b_avail) {
                best = Some((idx, avail));
            }
        }
        best.map(|(idx, _)| idx)
    }

    fn has_any_piece_in_flight(&self, piece_idx: usize) -> bool {
        self.in_flight
            .range((piece_idx, 0, 0)..=(piece_idx, u32::MAX, PeerId::MAX))
            .next()
            .is_some()
    }

    fn has_any_in_flight(&self, piece_idx: usize, offset: u32) -> bool {
        self.in_flight
            .range((piece_idx, offset, 0)..=(piece_idx, offset, PeerId::MAX))
            .next()
            .is_some()
    }

    fn count_in_flight(&self, piece_idx: usize, offset: u32) -> usize {
        self.in_flight
            .range((piece_idx, offset, 0)..=(piece_idx, offset, PeerId::MAX))
            .count()
    }

    fn first_unrequested_block_for_peer(
        &self,
        peer_id: PeerId,
        piece_idx: usize,
        ap: &ActivePiece,
    ) -> Option<usize> {
        let mut fallback: Option<usize> = None;
        for b in 0..ap.num_blocks {
            if ap.received[b] {
                continue;
            }
            if self.block_retry_count_by_idx(piece_idx, b) >= self.max_block_retries {
                continue;
            }
            let off = (b as u32) * BLOCK_SIZE;
            if self.has_any_in_flight(piece_idx, off) {
                continue;
            }
            let peer_fails = self
                .peer_block_failures
                .get(&(peer_id, piece_idx, b))
                .copied()
                .unwrap_or(0);
            if peer_fails == 0 {
                return Some(b);
            }
            if fallback.is_none() {
                fallback = Some(b);
            }
        }
        fallback
    }

    fn assign_block(
        &mut self,
        peer_id: PeerId,
        piece_idx: usize,
        b_idx: usize,
        now_ms: u64,
    ) -> Option<InFlightBlock> {
        let offset = (b_idx as u32) * BLOCK_SIZE;
        let length = self.block_length(piece_idx, offset)?;
        let retries = self.block_retry_count_by_idx(piece_idx, b_idx);
        let key = BlockKey {
            piece: piece_idx,
            offset,
            length,
        };
        let req = InFlightBlock {
            key,
            peer_id,
            requested_at_ms: now_ms,
            retries,
        };
        self.in_flight.insert((piece_idx, offset, peer_id), req);
        self.in_progress[piece_idx] = true;
        Some(req)
    }

    fn refresh_piece_in_progress(&mut self, piece_idx: usize) {
        if piece_idx >= self.num_pieces || self.completed[piece_idx] || self.verifying[piece_idx] {
            return;
        }
        let any_flight = self.has_any_piece_in_flight(piece_idx);
        let any_received = self
            .active_pieces
            .get(&piece_idx)
            .is_some_and(|ap| ap.received_count > 0);
        if !any_flight && !any_received {
            self.active_pieces.remove(&piece_idx);
            self.in_progress[piece_idx] = false;
        }
    }
}

pub fn peer_has_piece(bitfield: &[u8], idx: usize) -> bool {
    let byte = idx / 8;
    let bit = 7 - (idx % 8);
    bitfield.get(byte).is_some_and(|&b| (b & (1u8 << bit)) != 0)
}

pub fn set_peer_piece(bitfield: &mut Vec<u8>, idx: usize) {
    let byte = idx / 8;
    let bit = 7 - (idx % 8);
    if byte >= bitfield.len() {
        bitfield.resize(byte + 1, 0);
    }
    bitfield[byte] |= 1u8 << bit;
}

pub struct MultiFileStorage {
    files: Vec<(u64, u64, RawFile)>, // (offset, length, file)
}

impl MultiFileStorage {
    pub fn open(meta: &TorrentMeta, out_dir: &str) -> Result<(Self, bool), String> {
        let _ = mkdir_p(out_dir);
        let multi = meta.files.len() > 1;
        let base = if multi {
            let d = format!("{}/{}", out_dir.trim_end_matches('/'), meta.name);
            let _ = mkdir_p(&d);
            d
        } else {
            out_dir.trim_end_matches('/').to_string()
        };

        let mut existed_any = false;
        let mut opened = Vec::with_capacity(meta.files.len());
        for f in &meta.files {
            let mut full = base.clone();
            for seg in &f.path {
                if !full.is_empty() {
                    full.push('/');
                }
                full.push_str(seg);
            }
            if file_size(&full).is_some_and(|sz| sz > 0) {
                existed_any = true;
            }
            let rf = RawFile::open_rw_no_trunc(&full, f.length)?;
            opened.push((f.offset, f.length, rf));
        }
        Ok((Self { files: opened }, existed_any))
    }

    pub fn write_piece(&self, piece_offset: u64, data: &[u8]) -> Result<(), String> {
        let mut cursor = piece_offset;
        let mut remaining = data;
        for (f_off, f_len, rf) in &self.files {
            if remaining.is_empty() {
                break;
            }
            let f_end = f_off + f_len;
            if cursor >= f_end {
                continue;
            }
            if cursor < *f_off {
                return Err(String::from("piece offset gap"));
            }
            let rel_off = cursor - *f_off;
            let can_write = ((f_end - cursor) as usize).min(remaining.len());
            rf.pwrite_all(rel_off, &remaining[..can_write])?;
            cursor += can_write as u64;
            remaining = &remaining[can_write..];
        }
        Ok(())
    }

    pub fn read_piece(&self, piece_offset: u64, out: &mut [u8]) -> Result<(), String> {
        let mut cursor = piece_offset;
        let mut remaining = out;
        for (f_off, f_len, rf) in &self.files {
            if remaining.is_empty() {
                break;
            }
            let f_end = f_off + f_len;
            if cursor >= f_end {
                continue;
            }
            if cursor < *f_off {
                return Err(String::from("piece offset gap"));
            }
            let rel_off = cursor - *f_off;
            let can_read = ((f_end - cursor) as usize).min(remaining.len());
            rf.pread_all(rel_off, &mut remaining[..can_read])?;
            cursor += can_read as u64;
            remaining = &mut remaining[can_read..];
        }
        Ok(())
    }

    pub fn sync_all(&self) {
        for (_, _, rf) in &self.files {
            rf.sync_all();
        }
    }
}

fn generate_peer_id() -> [u8; 20] {
    let mut pid = [0u8; 20];
    pid[..8].copy_from_slice(b"-YV0100-");
    rand_bytes(&mut pid[8..]);
    for b in &mut pid[8..] {
        *b = b'0' + (*b % 10);
    }
    pid
}

pub fn download_torrent<F>(
    source: TorrentSource,
    out_dir: &str,
    max_peers: usize,
    cancel: &Arc<AtomicBool>,
    on_progress: F,
) -> Result<DownloadOutcome, String>
where
    F: FnMut(DownloadProgress) + Send,
{
    download_torrent_with_mode(
        source,
        out_dir,
        max_peers,
        TransferMode::DownloadOnly,
        cancel,
        on_progress,
    )
}

pub fn download_torrent_with_mode<F>(
    source: TorrentSource,
    out_dir: &str,
    max_peers: usize,
    mode: TransferMode,
    cancel: &Arc<AtomicBool>,
    mut on_progress: F,
) -> Result<DownloadOutcome, String>
where
    F: FnMut(DownloadProgress) + Send,
{
    let t0 = monotonic_ms();
    let peer_id = generate_peer_id();

    let (info_hash, initial_trackers, seed_peers, pre_meta) = match source {
        TorrentSource::Meta(m) => (m.info_hash, m.trackers.clone(), Vec::new(), Some(m)),
        TorrentSource::Magnet(mag) => {
            let sp: Vec<PeerAddr> = mag
                .peers
                .iter()
                .map(|&(ip, port)| PeerAddr::new(ip, port))
                .collect();
            (mag.info_hash, mag.trackers, sp, None)
        }
    };

    // 1. Discover peers via Trackers + Kademlia DHT in parallel
    let mut peer_set: BTreeSet<PeerAddr> = seed_peers.into_iter().collect();
    let params = AnnounceParams {
        info_hash,
        peer_id,
        port: 6881,
        uploaded: 0,
        downloaded: 0,
        left: pre_meta.as_ref().map(|m| m.total_length).unwrap_or(1),
    };
    let dht_target = max_peers.max(64);
    let dht_peers_slot: Arc<Mutex<Vec<PeerAddr>>> = Arc::new(Mutex::new(Vec::new()));
    let dht_slot_ref = Arc::clone(&dht_peers_slot);
    let dht_handle = spawn_thread(move || {
        let found = DhtClient::discover_peers(info_hash, dht_target, 6_000);
        *dht_slot_ref.lock() = found;
    })
    .ok();

    for p in announce_all(&initial_trackers, &params) {
        peer_set.insert(p);
    }
    if let Some(h) = dht_handle {
        h.join();
    }
    for p in dht_peers_slot.lock().drain(..) {
        peer_set.insert(p);
    }
    let mut initial_peers: Vec<PeerAddr> = peer_set.iter().copied().collect();
    if initial_peers.is_empty() {
        return Err(String::from("torrent: no peers found via trackers or DHT"));
    }

    // 2. Resolve metadata via BEP-9 ut_metadata if Magnet (with a deeper DHT retry if pass 1 fails)
    let meta = match pre_meta {
        Some(m) => m,
        None => {
            let info_bytes = match fetch_metadata_from_peers(
                info_hash,
                peer_id,
                &initial_peers,
                cancel,
            ) {
                Ok(b) => b,
                Err(first_err) => {
                    if cancel.load(Ordering::Relaxed) {
                        return Err(first_err);
                    }
                    let extra = DhtClient::discover_peers(info_hash, 128, 8_000);
                    let mut retry_peers = Vec::new();
                    for p in extra {
                        if peer_set.insert(p) {
                            retry_peers.push(p);
                            initial_peers.push(p);
                        }
                    }
                    if retry_peers.is_empty() {
                        return Err(first_err);
                    }
                    fetch_metadata_from_peers(info_hash, peer_id, &retry_peers, cancel)?
                }
            };
            TorrentMeta::from_info_dict(&info_bytes, info_hash, initial_trackers)?
        }
    };

    let (storage_raw, existed_any) = MultiFileStorage::open(&meta, out_dir)?;
    let mut sched_init = PieceScheduler::new(&meta);
    let mut already_done = 0u64;
    if existed_any {
        let mut check_buf = vec![0u8; meta.piece_length as usize];
        for idx in 0..sched_init.num_pieces {
            if cancel.load(Ordering::Relaxed) {
                return Err(String::from("torrent download canceled"));
            }
            let psz = sched_init.piece_size(idx);
            let offset = idx as u64 * meta.piece_length;
            if storage_raw
                .read_piece(offset, &mut check_buf[..psz])
                .is_ok()
                && sha1(&check_buf[..psz]) == meta.pieces[idx]
            {
                sched_init.mark_completed(idx);
                already_done += psz as u64;
            }
        }
    }

    if sched_init.is_done() {
        storage_raw.sync_all();
        let elapsed_ms = monotonic_ms().saturating_sub(t0).max(1);
        return Ok(DownloadOutcome {
            output_path: format!("{}/{}", out_dir.trim_end_matches('/'), meta.name),
            total_bytes: meta.total_length,
            elapsed_ms,
            segments_used: 0,
            avg_speed_bps: meta.total_length.saturating_mul(1000) / elapsed_ms,
        });
    }

    let storage = Arc::new(storage_raw);
    let scheduler = Arc::new(Mutex::new(sched_init));
    let meta_arc = Arc::new(meta);
    let seen_init: BTreeSet<PeerAddr> = initial_peers.iter().copied().collect();
    let seen_peers = Arc::new(Mutex::new(seen_init));
    let peer_queue = Arc::new(Mutex::new(initial_peers));
    let downloaded = Arc::new(AtomicU64::new(already_done));
    let active_workers = Arc::new(AtomicU64::new(0));
    let connected_peers = Arc::new(AtomicU64::new(0));
    let next_peer_id = Arc::new(AtomicU64::new(1));

    let worker_count = max_peers.clamp(1, 32);
    let mut handles = Vec::with_capacity(worker_count);
    for _ in 0..worker_count {
        let meta_c = Arc::clone(&meta_arc);
        let sched_c = Arc::clone(&scheduler);
        let stor_c = Arc::clone(&storage);
        let pq_c = Arc::clone(&peer_queue);
        let seen_c = Arc::clone(&seen_peers);
        let dl_c = Arc::clone(&downloaded);
        let cancel_c = Arc::clone(cancel);
        let act_c = Arc::clone(&active_workers);
        let conn_c = Arc::clone(&connected_peers);
        let npid_c = Arc::clone(&next_peer_id);
        act_c.fetch_add(1, Ordering::Relaxed);

        let h = spawn_thread(move || {
            loop {
                if cancel_c.load(Ordering::Relaxed) || sched_c.lock().is_done() {
                    break;
                }
                let next_peer = pq_c.lock().pop();
                if let Some(addr) = next_peer {
                    conn_c.fetch_add(1, Ordering::Relaxed);
                    let pid = npid_c.fetch_add(1, Ordering::Relaxed);
                    let _ = run_peer_worker(
                        pid, addr, peer_id, mode, &meta_c, &sched_c, &stor_c, &pq_c, &seen_c,
                        &dl_c, &cancel_c,
                    );
                    conn_c.fetch_sub(1, Ordering::Relaxed);
                } else {
                    // Stay alive (without busy-spinning) while other workers remain connected
                    // so peers discovered dynamically via ut_pex are picked up immediately.
                    if conn_c.load(Ordering::Relaxed) == 0 {
                        break;
                    }
                    sleep_ms(25);
                }
            }
            act_c.fetch_sub(1, Ordering::Relaxed);
        })?;
        handles.push(h);
    }

    let total = meta_arc.total_length;
    let mut last_bytes = already_done;
    let mut last_tick = monotonic_ms();
    let mut ema_speed = 0.0f64;

    while active_workers.load(Ordering::Relaxed) > 0 {
        sleep_ms(150);
        if cancel.load(Ordering::Relaxed) {
            scheduler.lock().cancel();
        }
        let now_ms = monotonic_ms();
        let now_bytes = downloaded.load(Ordering::Relaxed).min(total);
        let dt = now_ms.saturating_sub(last_tick).max(1) as f64 / 1000.0;
        let inst = (now_bytes.saturating_sub(last_bytes)) as f64 / dt;
        ema_speed = if ema_speed == 0.0 {
            inst
        } else {
            0.35 * inst + 0.65 * ema_speed
        };
        last_bytes = now_bytes;
        last_tick = now_ms;
        on_progress(DownloadProgress {
            downloaded_bytes: now_bytes,
            total_bytes: total,
            speed_bps: ema_speed as u64,
            active_segments: active_workers.load(Ordering::Relaxed) as usize,
            output_path: None,
        });
    }

    for h in handles {
        h.join();
    }
    storage.sync_all();

    if cancel.load(Ordering::Relaxed) {
        return Err(String::from("torrent download canceled"));
    }
    if !scheduler.lock().is_done() {
        return Err(String::from("torrent incomplete: all peers disconnected"));
    }

    // Download Only invariant: immediately stop after completion + SHA-1 verification; never seed.
    let elapsed_ms = monotonic_ms().saturating_sub(t0).max(1);
    let session_bytes = total.saturating_sub(already_done).max(1);
    let avg_speed_bps = session_bytes.saturating_mul(1000) / elapsed_ms;
    Ok(DownloadOutcome {
        output_path: format!("{}/{}", out_dir.trim_end_matches('/'), meta_arc.name),
        total_bytes: total,
        elapsed_ms,
        segments_used: worker_count,
        avg_speed_bps,
    })
}

/// RAII guard ensuring a disconnected peer always releases its availability & in-flight blocks.
struct PeerCleanupGuard<'a> {
    peer_id: PeerId,
    scheduler: &'a Mutex<PieceScheduler>,
}

impl<'a> Drop for PeerCleanupGuard<'a> {
    fn drop(&mut self) {
        let _ = self.scheduler.lock().remove_peer(self.peer_id);
    }
}

/// RAII guard ensuring `verifying[piece_idx]` is ALWAYS cleared on any early return,
/// disk write error, or hash failure, preventing permanent piece verification deadlock.
struct PieceVerifyGuard<'a> {
    piece_idx: usize,
    scheduler: &'a Mutex<PieceScheduler>,
    disarmed: bool,
}

impl<'a> PieceVerifyGuard<'a> {
    fn new(piece_idx: usize, scheduler: &'a Mutex<PieceScheduler>) -> Self {
        Self {
            piece_idx,
            scheduler,
            disarmed: false,
        }
    }

    fn finish(mut self) -> bool {
        self.disarmed = true;
        self.scheduler.lock().finish_verified_piece(self.piece_idx)
    }

    fn fail(mut self) {
        self.disarmed = true;
        self.scheduler.lock().fail_verified_piece(self.piece_idx);
    }
}

impl<'a> Drop for PieceVerifyGuard<'a> {
    fn drop(&mut self) {
        if !self.disarmed {
            self.scheduler.lock().fail_verified_piece(self.piece_idx);
        }
    }
}

/// Verify SHA-1 and persist a completed piece completely outside the scheduler mutex.
/// Uses `PieceVerifyGuard` so `verifying[piece_idx]` can NEVER leak on hash mismatch or
/// `write_fn` error. Returns:
/// - `Ok(true)`: SHA-1 matched, write succeeded, and piece transitioned to completed for the first time.
/// - `Ok(false)`: SHA-1 mismatch (piece restored to schedulable) or already completed.
/// - `Err(e)`: `write_fn` failed (piece restored to schedulable via RAII Drop).
pub fn verify_and_commit_piece<F>(
    scheduler: &Mutex<PieceScheduler>,
    piece_idx: usize,
    expected_hash: &[u8; 20],
    data: &[u8],
    write_fn: F,
) -> Result<bool, String>
where
    F: FnOnce(&[u8]) -> Result<(), String>,
{
    let guard = PieceVerifyGuard::new(piece_idx, scheduler);
    if sha1(data) != *expected_hash {
        guard.fail();
        return Ok(false);
    }
    write_fn(data)?;
    Ok(guard.finish())
}

#[allow(clippy::too_many_arguments)]
fn run_peer_worker(
    worker_peer_id: PeerId,
    addr: PeerAddr,
    local_peer_id: [u8; 20],
    mode: TransferMode,
    meta: &TorrentMeta,
    scheduler: &Mutex<PieceScheduler>,
    storage: &MultiFileStorage,
    peer_queue: &Mutex<Vec<PeerAddr>>,
    seen_peers: &Mutex<BTreeSet<PeerAddr>>,
    downloaded: &AtomicU64,
    cancel: &AtomicBool,
) -> Result<(), String> {
    let mut conn = PeerConn::connect_with_mode(&addr, 5_000, mode)?;
    let hs = conn.perform_handshake(meta.info_hash, local_peer_id)?;
    conn.set_nonblocking(true)?;

    if hs.supports_ext() {
        let _ = conn.queue_msg(&PeerMsg::Extended {
            ext_id: EXT_ID_HANDSHAKE,
            payload: build_ext_handshake_with_mode(
                LOCAL_UT_METADATA_ID,
                LOCAL_UT_PEX_ID,
                None,
                mode,
            ),
        });
    }
    conn.queue_msg(&PeerMsg::Interested)?;
    conn.flush_tx_nonblocking()?;

    scheduler.lock().register_peer(worker_peer_id);
    let _cleanup = PeerCleanupGuard {
        peer_id: worker_peer_id,
        scheduler,
    };

    let mut pipeline = AdaptivePipeline::new(PipelineConfig::default(), monotonic_ms());
    let mut upload_guard = PeerUploadGuard::new(mode);
    let mut choked = true;
    let mut rx_batch: Vec<PeerMsg> = Vec::with_capacity(64);

    loop {
        if cancel.load(Ordering::Relaxed) || scheduler.lock().is_done() {
            return Ok(());
        }

        let now = monotonic_ms();
        let timeout_ms = pipeline.request_timeout_ms();

        // 1. Reap timed-out requests & drain endgame CANCELs under brief lock (zero I/O under lock).
        let (timed_out, pending_cancels) = {
            let mut sched = scheduler.lock();
            let to = sched.reap_timed_out_requests(worker_peer_id, now, timeout_ms);
            let cancels = sched.drain_pending_cancels(worker_peer_id);
            (to, cancels)
        };

        if !timed_out.is_empty() {
            pipeline.on_timeout_batch(timed_out.len(), now);
            for req in timed_out {
                let _ = conn.queue_msg(&PeerMsg::Cancel {
                    index: req.key.piece as u32,
                    begin: req.key.offset,
                    length: req.key.length,
                });
            }
        }
        for key in pending_cancels {
            let _ = conn.queue_msg(&PeerMsg::Cancel {
                index: key.piece as u32,
                begin: key.offset,
                length: key.length,
            });
        }

        // 2. Fill adaptive BDP request pipeline when unchoked (zero network I/O under lock).
        if !choked {
            let target_depth = pipeline.current_depth();
            let to_request: Vec<InFlightBlock> = {
                let mut sched = scheduler.lock();
                let mut batch = Vec::new();
                let mut cur_flight = sched.in_flight_count_for_peer(worker_peer_id);
                while cur_flight < target_depth {
                    if let Some(req) = sched.request_next_block(worker_peer_id, now) {
                        batch.push(req);
                        cur_flight += 1;
                    } else {
                        break;
                    }
                }
                batch
            };
            for req in to_request {
                conn.queue_msg(&PeerMsg::Request {
                    index: req.key.piece as u32,
                    begin: req.key.offset,
                    length: req.key.length,
                })?;
            }
        }

        // Flush any queued outbound messages without blocking.
        conn.flush_tx_nonblocking()?;

        // 3. Poll briefly for POLLIN and (when TX queued) POLLOUT so cancels, timeouts,
        // and completion wake promptly without ever blocking on partial reads or writes.
        let ev = conn.poll_io(50)?;
        if ev.err || ev.nval {
            return Err(String::from("peer socket error"));
        }
        if ev.writable && conn.has_pending_tx() {
            conn.flush_tx_nonblocking()?;
        }
        if !(ev.readable || ev.hup) {
            continue;
        }

        rx_batch.clear();
        let eof = conn.pump_rx_nonblocking(&mut rx_batch, 64)?;

        for msg in rx_batch.drain(..) {
            if cancel.load(Ordering::Relaxed) || scheduler.lock().is_done() {
                return Ok(());
            }
            match msg {
                PeerMsg::KeepAlive => {}
                PeerMsg::Choke => {
                    choked = true;
                    pipeline.on_peer_instability(monotonic_ms());
                    let _ = scheduler.lock().release_peer_requests(worker_peer_id);
                }
                PeerMsg::Unchoke => choked = false,
                PeerMsg::Bitfield(bf) => {
                    scheduler.lock().set_peer_bitfield(worker_peer_id, &bf);
                }
                PeerMsg::Have(idx) => {
                    scheduler.lock().set_peer_have(worker_peer_id, idx as usize);
                }
                PeerMsg::HaveAll => {
                    let full = vec![0xFFu8; (meta.pieces.len() + 7) / 8];
                    scheduler.lock().set_peer_bitfield(worker_peer_id, &full);
                }
                PeerMsg::HaveNone | PeerMsg::Port(_) | PeerMsg::Ignored(_) => {}
                PeerMsg::Request {
                    index,
                    begin,
                    length,
                } => {
                    // Hard Download Only invariant: reject incoming block requests without reading disk or sending Piece.
                    let _ = upload_guard.handle_incoming_request(index, begin, length);
                }
                PeerMsg::Extended { ext_id, payload } if ext_id == EXT_ID_HANDSHAKE => {
                    if let Ok(ext_hs) = parse_ext_handshake(&payload) {
                        if let Some(reqq) = ext_hs.reqq {
                            pipeline.set_remote_reqq(reqq);
                        }
                    }
                }
                PeerMsg::Extended { ext_id, payload } if ext_id == LOCAL_UT_PEX_ID => {
                    if let Ok(new_peers) = parse_ut_pex(&payload) {
                        let mut seen = seen_peers.lock();
                        let mut q = peer_queue.lock();
                        for p in new_peers {
                            if q.len() < 128 && seen.insert(p) {
                                q.push(p);
                            }
                        }
                    }
                }
                PeerMsg::Piece {
                    index,
                    begin,
                    block,
                } => {
                    let recv_now = monotonic_ms();
                    let res = scheduler.lock().on_block_received(
                        worker_peer_id,
                        index as usize,
                        begin,
                        &block,
                        recv_now,
                    );
                    match res {
                        BlockAcceptResult::Accepted {
                            block_len, rtt_ms, ..
                        } => {
                            pipeline.on_block_received(block_len, rtt_ms, recv_now);
                            downloaded.fetch_add(block_len as u64, Ordering::Relaxed);
                        }
                        BlockAcceptResult::PieceReady {
                            piece_idx,
                            data,
                            block_len,
                            rtt_ms,
                            ..
                        } => {
                            pipeline.on_block_received(block_len, rtt_ms, recv_now);
                            downloaded.fetch_add(block_len as u64, Ordering::Relaxed);
                            // SHA-1 verification and disk pwrite64 happen completely outside scheduler lock.
                            // PieceVerifyGuard guarantees `verifying[piece_idx]` is cleared on any error.
                            let offset = piece_idx as u64 * meta.piece_length;
                            match verify_and_commit_piece(
                                scheduler,
                                piece_idx,
                                &meta.pieces[piece_idx],
                                &data,
                                |bytes| storage.write_piece(offset, bytes),
                            ) {
                                Ok(true) => {}
                                Ok(false) => {
                                    // Roll back progress for corrupt piece that failed SHA-1.
                                    let rollback = data.len() as u64;
                                    let _ = downloaded.fetch_update(
                                        Ordering::Relaxed,
                                        Ordering::Relaxed,
                                        |cur| Some(cur.saturating_sub(rollback)),
                                    );
                                    pipeline.on_peer_instability(recv_now);
                                }
                                Err(e) => {
                                    return Err(e);
                                }
                            }
                        }
                        BlockAcceptResult::DuplicateIgnored { .. } => {}
                        BlockAcceptResult::InvalidBlock => {
                            pipeline.on_peer_instability(recv_now);
                        }
                    }
                }
                _ => {}
            }
        }

        if eof || ev.hup {
            return Err(String::from("peer disconnected (EOF)"));
        }
    }
}
