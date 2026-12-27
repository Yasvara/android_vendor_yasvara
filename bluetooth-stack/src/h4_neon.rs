// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! ARMv9.2 NEON128 vectorized H4/IBS stream scanner, fast packet copier,
//! pre-allocated fixed packet slabs, lock-free SPSC ring buffer, and
//! zero-allocation streaming H4 + Qualcomm IBS deframer.
//!
//! Strictly ZERO SVE/SVE2 instructions and ZERO per-packet heap allocations.

use core::cell::UnsafeCell;
#[cfg(target_arch = "aarch64")]
use core::ptr;
use core::sync::atomic::{AtomicUsize, Ordering};

/// Maximum single HCI packet payload (excluding the 1-byte H4 indicator).
/// Accommodates full-size ACL (up to 2048+4 B), ISO (up to 2048+4 B),
/// SCO (up to 255+3 B), Event (up to 255+2 B), and Command (up to 255+3 B)
/// with generous headroom (>2x Qualcomm 1021 B ACL MTU) and minimal static RSS.
pub const MAX_HCI_PACKET_LEN: usize = 2064;

/// Qualcomm In-Band Sleep (IBS) single-byte control codes.
pub const IBS_WAKE_ACK: u8 = 0xFC;
pub const IBS_WAKE_IND: u8 = 0xFD;
pub const IBS_SLEEP_IND: u8 = 0xFE;

/// Standard Bluetooth UART H4 packet indicator bytes.
pub const H4_CMD: u8 = 0x01;
pub const H4_ACL: u8 = 0x02;
pub const H4_SCO: u8 = 0x03;
pub const H4_EVT: u8 = 0x04;
pub const H4_ISO: u8 = 0x05;

/// Threshold of consecutive invalid indicator bytes before declaring UART
/// out-of-sync and triggering SSR (matches stock `MAX_INVALID_BYTES = 4`).
pub const MAX_INVALID_INDICATOR_BYTES: u32 = 4;

/// Returns `true` if `b` is one of the 3 Qualcomm IBS control bytes (`0xFC`/`0xFD`/`0xFE`).
#[inline(always)]
pub const fn is_ibs_byte(b: u8) -> bool {
    b == IBS_SLEEP_IND || (b & 0xFE) == IBS_WAKE_ACK
}

/// Returns `true` if `b` is a valid Bluetooth H4 packet type (`0x01..=0x05`).
#[inline(always)]
pub const fn is_h4_packet_type(b: u8) -> bool {
    b >= H4_CMD && b <= H4_ISO
}

/// Returns the fixed header length (excluding the 1-byte H4 indicator) for a valid H4 type.
#[inline(always)]
pub const fn h4_header_len(pkt_type: u8) -> Option<usize> {
    match pkt_type {
        H4_CMD => Some(3), // opcode (2) + plen (1)
        H4_ACL => Some(4), // handle/flags (2) + plen (2)
        H4_SCO => Some(3), // handle/flags (2) + plen (1)
        H4_EVT => Some(2), // event_code (1) + plen (1)
        H4_ISO => Some(4), // handle/flags (2) + plen_14b (2)
        _ => None,
    }
}

/// Extracts the payload length from a completed H4 header slice.
#[inline(always)]
pub fn h4_payload_len(pkt_type: u8, hdr: &[u8]) -> Option<usize> {
    match pkt_type {
        H4_CMD if hdr.len() >= 3 => Some(hdr[2] as usize),
        H4_ACL if hdr.len() >= 4 => Some(u16::from_le_bytes([hdr[2], hdr[3]]) as usize),
        H4_SCO if hdr.len() >= 3 => Some(hdr[2] as usize),
        H4_EVT if hdr.len() >= 2 => Some(hdr[1] as usize),
        // Core Spec v5.2 Vol 4 Part E 5.4.5: ISO Data Load Length is 14 bits.
        H4_ISO if hdr.len() >= 4 => Some((u16::from_le_bytes([hdr[2], hdr[3]]) & 0x3FFF) as usize),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// NEON128 Vectorized IBS / H4 Scanner (O(n/16), strictly zero SVE/SVE2)
// ---------------------------------------------------------------------------

/// Scalar reference implementation: finds the index of the first IBS byte
/// (`0xFC`, `0xFD`, or `0xFE`) in `buf`.
#[inline]
pub fn find_first_ibs_scalar(buf: &[u8]) -> Option<usize> {
    for (i, &b) in buf.iter().enumerate() {
        if is_ibs_byte(b) {
            return Some(i);
        }
    }
    None
}

/// Scalar reference implementation: finds the index of the first byte that is
/// NOT an IBS control byte (`0xFC`, `0xFD`, `0xFE`).
#[inline]
pub fn find_first_non_ibs_scalar(buf: &[u8]) -> Option<usize> {
    for (i, &b) in buf.iter().enumerate() {
        if !is_ibs_byte(b) {
            return Some(i);
        }
    }
    None
}

/// NEON128-accelerated scanner: finds the index of the first IBS byte
/// (`0xFC`, `0xFD`, or `0xFE`) in `buf` in O(n/16) using `vld1q_u8` + `vceqq_u8`
/// + bitmask extraction.
#[inline]
pub fn find_first_ibs_neon(buf: &[u8]) -> Option<usize> {
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    {
        // SAFETY: NEON128 is statically guaranteed on our cortex-a720 target.
        unsafe { find_first_ibs_aarch64(buf) }
    }
    #[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
    {
        find_first_ibs_scalar(buf)
    }
}

/// NEON128-accelerated scanner: finds the index of the first non-IBS byte in `buf`.
#[inline]
pub fn find_first_non_ibs_neon(buf: &[u8]) -> Option<usize> {
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    {
        // SAFETY: NEON128 is statically guaranteed on our cortex-a720 target.
        unsafe { find_first_non_ibs_aarch64(buf) }
    }
    #[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
    {
        find_first_non_ibs_scalar(buf)
    }
}

/// Extracts a 16-bit lane bitmask from a NEON comparison vector (`0xFF` = match, `0x00` = miss).
#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
#[inline]
unsafe fn neon_movemask_u8(cmp: core::arch::aarch64::uint8x16_t) -> u16 {
    use core::arch::aarch64::*;
    const WEIGHTS: [u8; 16] = [1, 2, 4, 8, 16, 32, 64, 128, 1, 2, 4, 8, 16, 32, 64, 128];
    let w = vld1q_u8(WEIGHTS.as_ptr());
    let masked = vandq_u8(cmp, w);
    let lo = vaddv_u8(vget_low_u8(masked)) as u16;
    let hi = vaddv_u8(vget_high_u8(masked)) as u16;
    lo | (hi << 8)
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn find_first_ibs_aarch64(buf: &[u8]) -> Option<usize> {
    use core::arch::aarch64::*;
    let len = buf.len();
    let ptr = buf.as_ptr();
    let v_fc = vdupq_n_u8(IBS_WAKE_ACK);
    let v_fd = vdupq_n_u8(IBS_WAKE_IND);
    let v_fe = vdupq_n_u8(IBS_SLEEP_IND);

    let mut i = 0usize;
    while i + 16 <= len {
        let chunk = vld1q_u8(ptr.add(i));
        let m = vorrq_u8(
            vorrq_u8(vceqq_u8(chunk, v_fc), vceqq_u8(chunk, v_fd)),
            vceqq_u8(chunk, v_fe),
        );
        // Fast check: collapse 16 bytes to u64 max before extracting exact lane.
        let m64 = vreinterpretq_u64_u8(m);
        if (vgetq_lane_u64::<0>(m64) | vgetq_lane_u64::<1>(m64)) != 0 {
            let bits = neon_movemask_u8(m);
            return Some(i + bits.trailing_zeros() as usize);
        }
        i += 16;
    }

    find_first_ibs_scalar(&buf[i..]).map(|off| i + off)
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn find_first_non_ibs_aarch64(buf: &[u8]) -> Option<usize> {
    use core::arch::aarch64::*;
    let len = buf.len();
    let ptr = buf.as_ptr();
    let v_fc = vdupq_n_u8(IBS_WAKE_ACK);
    let v_fd = vdupq_n_u8(IBS_WAKE_IND);
    let v_fe = vdupq_n_u8(IBS_SLEEP_IND);

    let mut i = 0usize;
    while i + 16 <= len {
        let chunk = vld1q_u8(ptr.add(i));
        let is_ibs = vorrq_u8(
            vorrq_u8(vceqq_u8(chunk, v_fc), vceqq_u8(chunk, v_fd)),
            vceqq_u8(chunk, v_fe),
        );
        let not_ibs = vmvnq_u8(is_ibs);
        let m64 = vreinterpretq_u64_u8(not_ibs);
        if (vgetq_lane_u64::<0>(m64) | vgetq_lane_u64::<1>(m64)) != 0 {
            let bits = neon_movemask_u8(not_ibs);
            return Some(i + bits.trailing_zeros() as usize);
        }
        i += 16;
    }

    find_first_non_ibs_scalar(&buf[i..]).map(|off| i + off)
}

/// Counts occurrences of `(0xFC, 0xFD, 0xFE)` across a slice of consecutive IBS
/// bytes, or scans a 16-byte chunk for a specific target byte (used by NVM tag scanner).
#[inline]
pub fn find_u16_le_neon(buf: &[u8], needle_lo: u8) -> Option<usize> {
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    {
        // SAFETY: NEON128 is statically guaranteed on our cortex-a720 target.
        unsafe { find_byte_aarch64(buf, needle_lo) }
    }
    #[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
    {
        buf.iter().position(|&b| b == needle_lo)
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn find_byte_aarch64(buf: &[u8], needle: u8) -> Option<usize> {
    use core::arch::aarch64::*;
    let len = buf.len();
    let ptr = buf.as_ptr();
    let v_needle = vdupq_n_u8(needle);
    let mut i = 0usize;
    while i + 16 <= len {
        let chunk = vld1q_u8(ptr.add(i));
        let cmp = vceqq_u8(chunk, v_needle);
        let m64 = vreinterpretq_u64_u8(cmp);
        if (vgetq_lane_u64::<0>(m64) | vgetq_lane_u64::<1>(m64)) != 0 {
            let bits = neon_movemask_u8(cmp);
            return Some(i + bits.trailing_zeros() as usize);
        }
        i += 16;
    }
    buf[i..].iter().position(|&b| b == needle).map(|off| i + off)
}

// ---------------------------------------------------------------------------
// NEON128 Fast Non-Overlapping Frame Copy
// ---------------------------------------------------------------------------

/// Copies `src` into `dst` (which MUST have identical lengths), using 64-byte
/// unrolled NEON128 vector loads/stores + L1 prefetch for ACL/ISO/SCO frames.
#[inline]
pub fn copy_fast(dst: &mut [u8], src: &[u8]) {
    debug_assert_eq!(dst.len(), src.len());
    let len = dst.len().min(src.len());
    if len == 0 {
        return;
    }
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    {
        if len >= 64 {
            // SAFETY: `dst` and `src` are disjoint valid slices of length >= `len`.
            unsafe {
                copy_neon_aarch64(dst.as_mut_ptr(), src.as_ptr(), len);
            }
            return;
        }
    }
    dst[..len].copy_from_slice(&src[..len]);
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn copy_neon_aarch64(dst: *mut u8, src: *const u8, len: usize) {
    use core::arch::aarch64::*;
    let mut i = 0usize;
    while i + 64 <= len {
        if i + 256 < len {
            yasvara_hw::mem::prefetch_read_l1(src.add(i + 256));
        }
        let v0 = vld1q_u8(src.add(i));
        let v1 = vld1q_u8(src.add(i + 16));
        let v2 = vld1q_u8(src.add(i + 32));
        let v3 = vld1q_u8(src.add(i + 48));
        vst1q_u8(dst.add(i), v0);
        vst1q_u8(dst.add(i + 16), v1);
        vst1q_u8(dst.add(i + 32), v2);
        vst1q_u8(dst.add(i + 48), v3);
        i += 64;
    }
    while i + 16 <= len {
        let v = vld1q_u8(src.add(i));
        vst1q_u8(dst.add(i), v);
        i += 16;
    }
    if i < len {
        ptr::copy_nonoverlapping(src.add(i), dst.add(i), len - i);
    }
}

// ---------------------------------------------------------------------------
// Zero-Alloc Pre-Allocated Packet Slab & Lock-Free SPSC Ring Buffer
// ---------------------------------------------------------------------------

/// Cache-line padded wrapper to prevent false sharing between producer & consumer.
#[repr(align(64))]
struct CachePadded<T>(T);

/// Fixed-capacity inline packet slot (4096-byte payload + 1-byte H4 type + 2-byte len).
/// Stored with H4 indicator at `buf[0]` and HCI payload at `buf[1..1+len]` so
/// the UART TX path can write `[indicator, payload...]` in ONE contiguous `write()` syscall!
#[repr(C, align(64))]
pub struct PacketSlot {
    len: u16,
    buf: [u8; 1 + MAX_HCI_PACKET_LEN],
}

impl PacketSlot {
    /// Returns the H4 packet indicator (`0x01..=0x05`).
    #[inline(always)]
    pub fn pkt_type(&self) -> u8 {
        self.buf[0]
    }

    /// Returns the HCI payload (without H4 indicator).
    #[inline(always)]
    pub fn payload(&self) -> &[u8] {
        &self.buf[1..1 + (self.len as usize)]
    }

    /// Returns the full H4 wire frame (`[pkt_type, payload...]`) for single-syscall UART TX.
    #[inline(always)]
    pub fn wire_frame(&self) -> &[u8] {
        &self.buf[..1 + (self.len as usize)]
    }
}

/// Error returned when pushing to a full or oversized packet ring.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RingError {
    Full,
    Oversized,
}

/// Lock-free Single-Producer Single-Consumer fixed-slab packet ring.
/// `N` MUST be a power of two (enforced at compile time).
pub struct SpscPacketRing<const N: usize> {
    head: CachePadded<AtomicUsize>,
    tail: CachePadded<AtomicUsize>,
    slots: [UnsafeCell<PacketSlot>; N],
}

// SAFETY: `SpscPacketRing` enforces strict Acquire/Release ownership handoff of
// individual slots between a single producer and a single consumer.
unsafe impl<const N: usize> Sync for SpscPacketRing<N> {}
unsafe impl<const N: usize> Send for SpscPacketRing<N> {}

impl<const N: usize> SpscPacketRing<N> {
    const MASK: usize = N - 1;

    /// Allocates a zero-initialized ring on the heap once at init (never on the hot path).
    pub fn new_boxed() -> Box<Self> {
        assert!(N.is_power_of_two() && N >= 2, "SpscPacketRing capacity must be power of two >= 2");
        // Allocate directly in zeroed memory to avoid a huge stack temporary (~260 KB).
        let layout = std::alloc::Layout::new::<Self>();
        // SAFETY: `Self` is valid when all-zero (`AtomicUsize(0)`, `len=0`, `buf=[0]`).
        unsafe {
            let raw = std::alloc::alloc_zeroed(layout).cast::<Self>();
            if raw.is_null() {
                std::alloc::handle_alloc_error(layout);
            }
            Box::from_raw(raw)
        }
    }

    #[inline(always)]
    pub fn is_empty(&self) -> bool {
        self.head.0.load(Ordering::Acquire) == self.tail.0.load(Ordering::Acquire)
    }

    #[inline(always)]
    pub fn len(&self) -> usize {
        self.tail.0.load(Ordering::Acquire).wrapping_sub(self.head.0.load(Ordering::Acquire))
    }

    /// Resets head and tail to zero (caller must ensure no concurrent producer/consumer).
    pub fn clear(&self) {
        let t = self.tail.0.load(Ordering::Acquire);
        self.head.0.store(t, Ordering::Release);
    }

    /// Producer-only push: copies `(pkt_type, payload)` into the next free slab
    /// using NEON128 copy. Returns `Ok(was_empty)` so the caller can coalesce `eventfd` wakes.
    ///
    /// # Safety
    /// Caller must guarantee single-producer access (or external producer mutex).
    #[inline]
    pub unsafe fn try_push_unchecked(&self, pkt_type: u8, payload: &[u8]) -> Result<bool, RingError> {
        if payload.len() > MAX_HCI_PACKET_LEN {
            return Err(RingError::Oversized);
        }
        let tail = self.tail.0.load(Ordering::Relaxed);
        let head = self.head.0.load(Ordering::Acquire);
        let count = tail.wrapping_sub(head);
        if count >= N {
            return Err(RingError::Full);
        }
        let slot = &mut *self.slots[tail & Self::MASK].get();
        slot.buf[0] = pkt_type;
        slot.len = payload.len() as u16;
        copy_fast(&mut slot.buf[1..1 + payload.len()], payload);
        self.tail.0.store(tail.wrapping_add(1), Ordering::Release);
        Ok(count == 0)
    }

    /// Consumer-only peek at the front slot without popping (for partial non-blocking UART writes).
    ///
    /// # Safety
    /// Caller must guarantee single-consumer access.
    #[inline]
    pub unsafe fn peek_front_unchecked(&self) -> Option<&PacketSlot> {
        let head = self.head.0.load(Ordering::Relaxed);
        let tail = self.tail.0.load(Ordering::Acquire);
        if head == tail {
            return None;
        }
        Some(&*self.slots[head & Self::MASK].get())
    }

    /// Consumer-only pop of the front slot after `peek_front_unchecked` is fully processed.
    ///
    /// # Safety
    /// Caller must guarantee single-consumer access and non-empty ring.
    #[inline]
    pub unsafe fn advance_head_unchecked(&self) {
        let head = self.head.0.load(Ordering::Relaxed);
        self.head.0.store(head.wrapping_add(1), Ordering::Release);
    }

    /// Consumer-only pop invoking `f(pkt_type, payload)` with zero copy and zero allocation.
    ///
    /// # Safety
    /// Caller must guarantee single-consumer access.
    #[inline]
    pub unsafe fn try_pop_with_unchecked<F>(&self, f: F) -> bool
    where
        F: FnOnce(u8, &[u8]),
    {
        if let Some(slot) = self.peek_front_unchecked() {
            f(slot.pkt_type(), slot.payload());
            self.advance_head_unchecked();
            true
        } else {
            false
        }
    }
}

/// Multi-producer wrapper over [`SpscPacketRing`] where producers serialize on a
/// tiny producer-only lock (~50 ns NEON copy) while the UART consumer thread remains
/// 100% lock-free!
pub struct MpscPacketRing<const N: usize> {
    prod_lock: std::sync::Mutex<()>,
    ring: Box<SpscPacketRing<N>>,
}

impl<const N: usize> MpscPacketRing<N> {
    pub fn new() -> Self {
        Self { prod_lock: std::sync::Mutex::new(()), ring: SpscPacketRing::new_boxed() }
    }

    #[inline]
    pub fn try_push(&self, pkt_type: u8, payload: &[u8]) -> Result<bool, RingError> {
        let _guard = self.prod_lock.lock().unwrap_or_else(|e| e.into_inner());
        // SAFETY: `prod_lock` guarantees single-producer exclusion.
        unsafe { self.ring.try_push_unchecked(pkt_type, payload) }
    }

    #[inline(always)]
    pub fn is_empty(&self) -> bool {
        self.ring.is_empty()
    }

    #[inline(always)]
    pub fn len(&self) -> usize {
        self.ring.len()
    }

    pub fn clear(&self) {
        let _guard = self.prod_lock.lock().unwrap_or_else(|e| e.into_inner());
        self.ring.clear();
    }

    /// Lock-free consumer peek (single consumer thread only).
    #[inline]
    pub unsafe fn peek_front(&self) -> Option<&PacketSlot> {
        self.ring.peek_front_unchecked()
    }

    /// Lock-free consumer pop (single consumer thread only).
    #[inline]
    pub unsafe fn advance_head(&self) {
        self.ring.advance_head_unchecked();
    }

    /// Lock-free consumer pop with callback (single consumer thread only).
    #[inline]
    pub unsafe fn try_pop_with<F: FnOnce(u8, &[u8])>(&self, f: F) -> bool {
        self.ring.try_pop_with_unchecked(f)
    }
}

impl<const N: usize> Default for MpscPacketRing<N> {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------------------
// Zero-Alloc Streaming H4 + IBS Deframer
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParserState {
    ExpectIndicator,
    ReadHeader { pkt_type: u8, header_len: usize, received: usize },
    ReadPayload { pkt_type: u8, total_len: usize, received: usize },
}

/// Callback interface invoked synchronously by [`H4Parser::feed`] with zero heap allocation.
pub trait H4Sink {
    /// Called for each Qualcomm IBS control byte (`0xFC`, `0xFD`, `0xFE`) between H4 frames.
    fn on_ibs_byte(&mut self, byte: u8);
    /// Called when a complete H4 packet has been assembled (payload excludes indicator byte).
    fn on_packet(&mut self, pkt_type: u8, payload: &[u8]);
    /// Called when invalid bytes reach `MAX_INVALID_INDICATOR_BYTES` or a corrupt length is seen.
    fn on_out_of_sync(&mut self, bad_byte: u8, invalid_count: u32);
}

/// Zero-allocation streaming H4 + IBS parser backed by a single inline 4 KiB buffer.
pub struct H4Parser {
    state: ParserState,
    ibs_enabled: bool,
    invalid_bytes: u32,
    buf: [u8; MAX_HCI_PACKET_LEN],
}

impl H4Parser {
    pub fn new(ibs_enabled: bool) -> Self {
        Self {
            state: ParserState::ExpectIndicator,
            ibs_enabled,
            invalid_bytes: 0,
            buf: [0u8; MAX_HCI_PACKET_LEN],
        }
    }

    pub fn set_ibs_enabled(&mut self, enabled: bool) {
        self.ibs_enabled = enabled;
    }

    pub fn reset(&mut self) {
        self.state = ParserState::ExpectIndicator;
        self.invalid_bytes = 0;
    }

    pub fn invalid_byte_count(&self) -> u32 {
        self.invalid_bytes
    }

    /// Feeds a raw UART RX chunk into the deframer, dispatching IBS bytes and
    /// complete H4 packets to `sink` with ZERO heap allocations.
    pub fn feed<S: H4Sink>(&mut self, mut data: &[u8], sink: &mut S) {
        while !data.is_empty() {
            match self.state {
                ParserState::ExpectIndicator => {
                    // Fast NEON128 path: if IBS is enabled and the slice starts with IBS bytes,
                    // find the run of consecutive IBS bytes in O(n/16) and dispatch them.
                    if self.ibs_enabled && is_ibs_byte(data[0]) {
                        let non_ibs = find_first_non_ibs_neon(data).unwrap_or(data.len());
                        for &b in &data[..non_ibs] {
                            sink.on_ibs_byte(b);
                        }
                        data = &data[non_ibs..];
                        continue;
                    }

                    let indicator = data[0];
                    data = &data[1..];

                    if self.ibs_enabled && is_ibs_byte(indicator) {
                        sink.on_ibs_byte(indicator);
                        continue;
                    }

                    if let Some(hdr_len) = h4_header_len(indicator) {
                        self.state =
                            ParserState::ReadHeader { pkt_type: indicator, header_len: hdr_len, received: 0 };
                    } else {
                        self.invalid_bytes = self.invalid_bytes.saturating_add(1);
                        if self.invalid_bytes >= MAX_INVALID_INDICATOR_BYTES {
                            sink.on_out_of_sync(indicator, self.invalid_bytes);
                        }
                    }
                }
                ParserState::ReadHeader { pkt_type, header_len, mut received } => {
                    let need = header_len - received;
                    let take = need.min(data.len());
                    copy_fast(&mut self.buf[received..received + take], &data[..take]);
                    received += take;
                    data = &data[take..];

                    if received < header_len {
                        self.state = ParserState::ReadHeader { pkt_type, header_len, received };
                    } else {
                        let Some(plen) = h4_payload_len(pkt_type, &self.buf[..header_len]) else {
                            self.state = ParserState::ExpectIndicator;
                            self.invalid_bytes = self.invalid_bytes.saturating_add(1);
                            sink.on_out_of_sync(pkt_type, self.invalid_bytes);
                            continue;
                        };
                        let total = header_len.saturating_add(plen);
                        if total > MAX_HCI_PACKET_LEN {
                            self.state = ParserState::ExpectIndicator;
                            self.invalid_bytes = MAX_INVALID_INDICATOR_BYTES;
                            sink.on_out_of_sync(pkt_type, self.invalid_bytes);
                            continue;
                        }
                        if plen == 0 {
                            self.invalid_bytes = 0;
                            self.state = ParserState::ExpectIndicator;
                            sink.on_packet(pkt_type, &self.buf[..header_len]);
                        } else {
                            self.state = ParserState::ReadPayload {
                                pkt_type,
                                total_len: total,
                                received: header_len,
                            };
                        }
                    }
                }
                ParserState::ReadPayload { pkt_type, total_len, mut received } => {
                    let need = total_len - received;
                    let take = need.min(data.len());
                    copy_fast(&mut self.buf[received..received + take], &data[..take]);
                    received += take;
                    data = &data[take..];

                    if received < total_len {
                        self.state = ParserState::ReadPayload { pkt_type, total_len, received };
                    } else {
                        self.invalid_bytes = 0;
                        self.state = ParserState::ExpectIndicator;
                        sink.on_packet(pkt_type, &self.buf[..total_len]);
                    }
                }
            }
        }
    }
}
