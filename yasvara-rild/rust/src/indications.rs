//! Bounded `#![no_std]` unsolicited indication event queue for `yasvara-rild`.
//!
//! Uses a fixed-capacity ring buffer (`MAX_INDICATIONS = 64`) with zero heap
//! allocation. On overflow, the oldest unread indication is evicted and
//! `dropped_count` is incremented.

/// Fixed ring buffer capacity for queued unsolicited indications.
pub const MAX_INDICATIONS: usize = 64;

/// Fixed ring buffer capacity for queued mobile-terminated (MT) SMS PDUs.
pub const MAX_MT_SMS_QUEUE: usize = 32;

/// Maximum raw binary MT SMS PDU length in bytes (12B SMSC + 255B TPDU + margin).
pub const MAX_MT_SMS_RAW_LEN: usize = 272;

/// Maximum uppercase ASCII hex MT SMS PDU length in bytes.
pub const MAX_MT_SMS_HEX_LEN: usize = MAX_MT_SMS_RAW_LEN * 2;

/// Unsolicited RIL indication categories shared across the C ABI boundary.
#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum IndicationKind {
    #[default]
    None = 0,
    RadioStateChanged = 1,
    SimStatusChanged = 2,
    NetworkStateChanged = 3,
    SignalStrengthChanged = 4,
    DataCallListChanged = 5,
    CallStateChanged = 6,
    NewSms = 7,
    SimSlotStatusChanged = 8,
    UiccApplicationsEnablementChanged = 9,
    ModemReset = 10,
    Ussd = 11,
    LinkCapacityEstimateChanged = 12,
}

impl IndicationKind {
    /// Converts a raw `i32` discriminant into an `IndicationKind`, if valid.
    #[inline]
    pub const fn from_i32(value: i32) -> Option<Self> {
        match value {
            0 => Some(Self::None),
            1 => Some(Self::RadioStateChanged),
            2 => Some(Self::SimStatusChanged),
            3 => Some(Self::NetworkStateChanged),
            4 => Some(Self::SignalStrengthChanged),
            5 => Some(Self::DataCallListChanged),
            6 => Some(Self::CallStateChanged),
            7 => Some(Self::NewSms),
            8 => Some(Self::SimSlotStatusChanged),
            9 => Some(Self::UiccApplicationsEnablementChanged),
            10 => Some(Self::ModemReset),
            11 => Some(Self::Ussd),
            12 => Some(Self::LinkCapacityEstimateChanged),
            _ => None,
        }
    }

    /// Returns the raw `i32` discriminant for FFI transport.
    #[inline]
    pub const fn as_i32(self) -> i32 {
        self as i32
    }
}

/// C-ABI-compatible unsolicited indication payload (16 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RildIndication {
    pub kind: i32,
    pub slot: i32,
    pub arg0: i32,
    pub arg1: i32,
}

impl RildIndication {
    /// Zero-initialized indication constant for `const` ring buffer setup.
    pub const EMPTY: Self = Self {
        kind: IndicationKind::None as i32,
        slot: 0,
        arg0: 0,
        arg1: 0,
    };

    /// Constructs a new indication from a typed [`IndicationKind`].
    #[inline]
    pub const fn new(kind: IndicationKind, slot: i32, arg0: i32, arg1: i32) -> Self {
        Self {
            kind: kind as i32,
            slot,
            arg0,
            arg1,
        }
    }
}

/// Fixed-capacity, zero-allocation FIFO ring buffer for [`RildIndication`] events.
///
/// When full (`len == MAX_INDICATIONS`), [`push`](Self::push) overwrites and
/// evicts the oldest unread indication, incrementing `dropped_count`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IndicationQueue {
    buf: [RildIndication; MAX_INDICATIONS],
    head: usize,
    len: usize,
    dropped_count: u32,
}

impl IndicationQueue {
    /// Creates an empty `IndicationQueue` with zero heap allocation.
    #[inline]
    pub const fn new() -> Self {
        Self {
            buf: [RildIndication::EMPTY; MAX_INDICATIONS],
            head: 0,
            len: 0,
            dropped_count: 0,
        }
    }

    /// Pushes an indication to the back of the queue.
    ///
    /// If the queue is already at capacity (`MAX_INDICATIONS`), the oldest
    /// indication at `head` is overwritten/evicted and `dropped_count` is
    /// incremented (saturating at `u32::MAX`).
    #[inline]
    pub fn push(&mut self, indication: RildIndication) {
        if self.len == MAX_INDICATIONS {
            self.buf[self.head] = indication;
            self.head = (self.head + 1) % MAX_INDICATIONS;
            self.dropped_count = self.dropped_count.saturating_add(1);
        } else {
            let tail = (self.head + self.len) % MAX_INDICATIONS;
            self.buf[tail] = indication;
            self.len += 1;
        }
        crate::qrtr::signal_poll_wake();
    }

    /// Pops the oldest indication from the front of the queue, or returns `None` if empty.
    #[inline]
    pub fn pop(&mut self) -> Option<RildIndication> {
        if self.len == 0 {
            return None;
        }
        let item = self.buf[self.head];
        self.buf[self.head] = RildIndication::EMPTY;
        self.head = (self.head + 1) % MAX_INDICATIONS;
        self.len -= 1;
        Some(item)
    }

    /// Returns the number of queued indications.
    #[inline]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if no indications are queued.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns `true` if the queue is at maximum capacity (`MAX_INDICATIONS`).
    #[inline]
    pub const fn is_full(&self) -> bool {
        self.len == MAX_INDICATIONS
    }

    /// Returns the total number of indications evicted due to overflow since
    /// construction or the last [`clear`](Self::clear).
    #[inline]
    pub const fn dropped_count(&self) -> u32 {
        self.dropped_count
    }

    /// Clears all queued indications and resets `head`, `len`, and `dropped_count`.
    #[inline]
    pub fn clear(&mut self) {
        self.buf = [RildIndication::EMPTY; MAX_INDICATIONS];
        self.head = 0;
        self.len = 0;
        self.dropped_count = 0;
    }
}

impl Default for IndicationQueue {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

/// Bounded `#![no_std]` MT SMS PDU entry storing slot, QMI WMS `transaction_id`,
/// raw binary PDU bytes, and uppercase ASCII hex PDU bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MtSmsRecord {
    pub slot: i32,
    pub transaction_id: u32,
    pub raw_len: u16,
    pub hex_len: u16,
    pub raw_pdu: [u8; MAX_MT_SMS_RAW_LEN],
    pub hex_pdu: [u8; MAX_MT_SMS_HEX_LEN],
}

impl MtSmsRecord {
    /// Zero-initialized MT SMS record constant for `const` ring buffer setup.
    pub const EMPTY: Self = Self {
        slot: 0,
        transaction_id: 0,
        raw_len: 0,
        hex_len: 0,
        raw_pdu: [0u8; MAX_MT_SMS_RAW_LEN],
        hex_pdu: [0u8; MAX_MT_SMS_HEX_LEN],
    };

    /// Constructs a bounded [`MtSmsRecord`] from raw PDU bytes and encoded hex bytes.
    pub fn new(slot: i32, transaction_id: u32, raw: &[u8], hex: &[u8]) -> Self {
        let mut rec = Self::EMPTY;
        rec.slot = slot;
        rec.transaction_id = transaction_id;

        let rlen = raw.len().min(MAX_MT_SMS_RAW_LEN);
        rec.raw_pdu[..rlen].copy_from_slice(&raw[..rlen]);
        rec.raw_len = rlen as u16;

        let hlen = hex.len().min(MAX_MT_SMS_HEX_LEN);
        rec.hex_pdu[..hlen].copy_from_slice(&hex[..hlen]);
        rec.hex_len = hlen as u16;
        rec
    }

    /// Returns the valid slice of raw binary MT SMS PDU bytes.
    #[inline]
    pub fn raw_bytes(&self) -> &[u8] {
        let len = (self.raw_len as usize).min(MAX_MT_SMS_RAW_LEN);
        &self.raw_pdu[..len]
    }

    /// Returns the valid slice of ASCII hex MT SMS PDU bytes.
    #[inline]
    pub fn hex_bytes(&self) -> &[u8] {
        let len = (self.hex_len as usize).min(MAX_MT_SMS_HEX_LEN);
        &self.hex_pdu[..len]
    }

    /// Returns the ASCII hex MT SMS PDU as `&str` if valid UTF-8.
    #[inline]
    pub fn hex_str(&self) -> Option<&str> {
        core::str::from_utf8(self.hex_bytes()).ok()
    }
}

/// Fixed-capacity, zero-allocation FIFO ring buffer for [`MtSmsRecord`] payloads.
///
/// Paired with [`IndicationQueue`] so `YASVARA_IND_NEW_SMS` delivers real MT
/// SMS PDUs across the FFI boundary to `IRadioMessagingIndication::newSms`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MtSmsPduQueue {
    buf: [MtSmsRecord; MAX_MT_SMS_QUEUE],
    head: usize,
    len: usize,
    dropped_count: u32,
}

impl MtSmsPduQueue {
    /// Creates an empty `MtSmsPduQueue` with zero heap allocation.
    #[inline]
    pub const fn new() -> Self {
        Self {
            buf: [MtSmsRecord::EMPTY; MAX_MT_SMS_QUEUE],
            head: 0,
            len: 0,
            dropped_count: 0,
        }
    }

    /// Pushes an MT SMS PDU record to the back of the queue.
    ///
    /// On overflow (`len == MAX_MT_SMS_QUEUE`), evicts the oldest record at `head`
    /// and increments `dropped_count` (saturating at `u32::MAX`).
    #[inline]
    pub fn push(&mut self, record: MtSmsRecord) {
        if self.len == MAX_MT_SMS_QUEUE {
            self.buf[self.head] = record;
            self.head = (self.head + 1) % MAX_MT_SMS_QUEUE;
            self.dropped_count = self.dropped_count.saturating_add(1);
        } else {
            let tail = (self.head + self.len) % MAX_MT_SMS_QUEUE;
            self.buf[tail] = record;
            self.len += 1;
        }
    }

    /// Pops the oldest MT SMS PDU record from the queue, or `None` if empty.
    #[inline]
    pub fn pop(&mut self) -> Option<MtSmsRecord> {
        if self.len == 0 {
            return None;
        }
        let item = self.buf[self.head];
        self.buf[self.head] = MtSmsRecord::EMPTY;
        self.head = (self.head + 1) % MAX_MT_SMS_QUEUE;
        self.len -= 1;
        Some(item)
    }

    /// Pops the oldest MT SMS PDU record matching `slot`, preserving FIFO order
    /// for all remaining records.
    pub fn pop_for_slot(&mut self, slot: i32) -> Option<MtSmsRecord> {
        let mut match_offset = None;
        for offset in 0..self.len {
            let idx = (self.head + offset) % MAX_MT_SMS_QUEUE;
            if self.buf[idx].slot == slot {
                match_offset = Some(offset);
                break;
            }
        }
        let offset = match_offset?;
        let match_idx = (self.head + offset) % MAX_MT_SMS_QUEUE;
        let item = self.buf[match_idx];

        if offset == 0 {
            self.buf[self.head] = MtSmsRecord::EMPTY;
            self.head = (self.head + 1) % MAX_MT_SMS_QUEUE;
            self.len -= 1;
        } else {
            for pos in offset..(self.len - 1) {
                let dst = (self.head + pos) % MAX_MT_SMS_QUEUE;
                let src = (self.head + pos + 1) % MAX_MT_SMS_QUEUE;
                self.buf[dst] = self.buf[src];
            }
            let tail_idx = (self.head + self.len - 1) % MAX_MT_SMS_QUEUE;
            self.buf[tail_idx] = MtSmsRecord::EMPTY;
            self.len -= 1;
        }
        Some(item)
    }

    /// Returns the number of queued MT SMS PDU records.
    #[inline]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if no MT SMS PDU records are queued.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns `true` if the MT SMS PDU queue is at capacity.
    #[inline]
    pub const fn is_full(&self) -> bool {
        self.len == MAX_MT_SMS_QUEUE
    }

    /// Returns the number of MT SMS PDU records evicted due to overflow.
    #[inline]
    pub const fn dropped_count(&self) -> u32 {
        self.dropped_count
    }

    /// Clears all queued MT SMS PDU records and resets counters.
    #[inline]
    pub fn clear(&mut self) {
        self.buf = [MtSmsRecord::EMPTY; MAX_MT_SMS_QUEUE];
        self.head = 0;
        self.len = 0;
        self.dropped_count = 0;
    }
}

impl Default for MtSmsPduQueue {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::{align_of, size_of};

    fn make_ind(kind: IndicationKind, seq: i32) -> RildIndication {
        RildIndication::new(kind, seq % 2, seq, seq * 10)
    }

    #[test]
    fn c_abi_layout_is_16_bytes() {
        assert_eq!(size_of::<RildIndication>(), 16);
        assert_eq!(align_of::<RildIndication>(), 4);
    }

    #[test]
    fn indication_kind_discriminants() {
        assert_eq!(IndicationKind::None as i32, 0);
        assert_eq!(IndicationKind::RadioStateChanged as i32, 1);
        assert_eq!(IndicationKind::SimStatusChanged as i32, 2);
        assert_eq!(IndicationKind::NetworkStateChanged as i32, 3);
        assert_eq!(IndicationKind::SignalStrengthChanged as i32, 4);
        assert_eq!(IndicationKind::DataCallListChanged as i32, 5);
        assert_eq!(IndicationKind::CallStateChanged as i32, 6);
        assert_eq!(IndicationKind::NewSms as i32, 7);
        assert_eq!(IndicationKind::SimSlotStatusChanged as i32, 8);
        assert_eq!(IndicationKind::UiccApplicationsEnablementChanged as i32, 9);
        assert_eq!(IndicationKind::ModemReset as i32, 10);
        assert_eq!(IndicationKind::Ussd as i32, 11);
        assert_eq!(IndicationKind::LinkCapacityEstimateChanged as i32, 12);

        for raw in 0..=12 {
            let kind = IndicationKind::from_i32(raw).expect("valid discriminant");
            assert_eq!(kind.as_i32(), raw);
        }
        assert_eq!(IndicationKind::from_i32(-1), None);
        assert_eq!(IndicationKind::from_i32(13), None);
    }

    #[test]
    fn fifo_order_and_basic_ops() {
        let mut q = IndicationQueue::new();
        assert!(q.is_empty());
        assert_eq!(q.len(), 0);
        assert_eq!(q.dropped_count(), 0);
        assert_eq!(q.pop(), None);

        let a = make_ind(IndicationKind::RadioStateChanged, 1);
        let b = make_ind(IndicationKind::SimStatusChanged, 2);
        let c = make_ind(IndicationKind::NewSms, 3);

        q.push(a);
        q.push(b);
        q.push(c);

        assert!(!q.is_empty());
        assert_eq!(q.len(), 3);
        assert_eq!(q.dropped_count(), 0);

        assert_eq!(q.pop(), Some(a));
        assert_eq!(q.pop(), Some(b));
        assert_eq!(q.pop(), Some(c));
        assert_eq!(q.pop(), None);
        assert!(q.is_empty());
        assert_eq!(q.len(), 0);
    }

    #[test]
    fn ring_buffer_wraparound() {
        let mut q = IndicationQueue::new();

        let mut next_seq = 0i32;
        for _round in 0..5 {
            for _ in 0..40 {
                q.push(make_ind(IndicationKind::SignalStrengthChanged, next_seq));
                next_seq += 1;
            }
            assert_eq!(q.len(), 40);
            assert_eq!(q.dropped_count(), 0);

            let start_seq = next_seq - 40;
            for offset in 0..40 {
                let popped = q.pop().expect("expected wrapped item");
                assert_eq!(popped.arg0, start_seq + offset);
                assert_eq!(popped.arg1, (start_seq + offset) * 10);
            }
            assert!(q.is_empty());
        }
    }

    #[test]
    fn overflow_evicts_oldest_and_tracks_dropped_count() {
        let mut q = IndicationQueue::new();
        let total_pushed = (MAX_INDICATIONS as i32) + 17;

        for seq in 0..total_pushed {
            q.push(make_ind(IndicationKind::NetworkStateChanged, seq));
        }

        assert_eq!(q.len(), MAX_INDICATIONS);
        assert!(q.is_full());
        assert_eq!(q.dropped_count(), 17);

        for expected_seq in 17..total_pushed {
            let item = q.pop().expect("expected surviving item");
            assert_eq!(item.arg0, expected_seq);
        }
        assert!(q.is_empty());
        assert_eq!(q.pop(), None);
        assert_eq!(q.dropped_count(), 17);
    }

    #[test]
    fn clear_resets_queue_and_dropped_count() {
        let mut q = IndicationQueue::new();
        for seq in 0..(MAX_INDICATIONS as i32 + 5) {
            q.push(make_ind(IndicationKind::CallStateChanged, seq));
        }
        assert_eq!(q.len(), MAX_INDICATIONS);
        assert_eq!(q.dropped_count(), 5);

        q.clear();
        assert!(q.is_empty());
        assert_eq!(q.len(), 0);
        assert_eq!(q.dropped_count(), 0);
        assert_eq!(q.pop(), None);

        let fresh = make_ind(IndicationKind::DataCallListChanged, 99);
        q.push(fresh);
        assert_eq!(q.len(), 1);
        assert_eq!(q.pop(), Some(fresh));
    }

    #[test]
    fn mt_sms_pdu_queue_fifo_slot_filter_and_overflow() {
        let mut q = MtSmsPduQueue::new();
        assert!(q.is_empty());
        assert_eq!(q.pop(), None);
        assert_eq!(q.pop_for_slot(0), None);

        let r0 = MtSmsRecord::new(0, 10, &[0x04, 0x91, 0x62], b"049162");
        let r1 = MtSmsRecord::new(1, 11, &[0xAA, 0xBB], b"AABB");
        let r2 = MtSmsRecord::new(0, 12, &[0xCC, 0xDD], b"CCDD");

        q.push(r0);
        q.push(r1);
        q.push(r2);
        assert_eq!(q.len(), 3);

        // Slot-specific pop extracts slot 1 from the middle without disturbing slot 0 order.
        let popped_s1 = q.pop_for_slot(1).expect("slot 1 record");
        assert_eq!(popped_s1.transaction_id, 11);
        assert_eq!(popped_s1.raw_bytes(), &[0xAA, 0xBB]);
        assert_eq!(popped_s1.hex_str(), Some("AABB"));
        assert_eq!(q.pop_for_slot(1), None);

        assert_eq!(q.pop_for_slot(0).unwrap().transaction_id, 10);
        assert_eq!(q.pop_for_slot(0).unwrap().transaction_id, 12);
        assert!(q.is_empty());

        // Overflow evicts oldest and tracks dropped_count.
        for seq in 0..(MAX_MT_SMS_QUEUE as u32 + 5) {
            q.push(MtSmsRecord::new(0, seq, &[seq as u8], b"00"));
        }
        assert!(q.is_full());
        assert_eq!(q.dropped_count(), 5);
        assert_eq!(q.pop().unwrap().transaction_id, 5);
    }
}
