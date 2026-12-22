//! Pure-OSS state engines for Android `IRadioVoice` V3 and `IRadioMessaging` V3.
//!
//! Designed for `#![no_std]` with `extern crate alloc;` (no `std::` usage outside
//! `#[cfg(test)]`).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::indications::{IndicationKind, IndicationQueue, MtSmsPduQueue, MtSmsRecord, RildIndication};
use crate::qmi_codecs::{
    self, decode_voice_ussd, decode_voice_ussd_failure_cause, encode_voice_answer_ussd,
    encode_voice_cancel_ussd, encode_voice_orig_ussd, find_tlv, map_voice_ussd_error_mode,
    parse_qmi_result, TlvBuilder, VoiceUssdMessage, VOICE_USSD_DCS_ASCII, QMI_CTRL_IND,
    QMI_CTRL_RESP, QMI_ERR_MALFORMED_MSG, QMI_RESULT_SUCCESS, QMI_VOICE_ANSWER_USSD,
    QMI_VOICE_ORIG_USSD, QMI_VOICE_ORIG_USSD_NO_WAIT_IND, QMI_VOICE_USSD_IND,
    QMI_VOICE_USSD_RELEASE_IND,
    QMI_WMS_GET_SMSC_ADDRESS, QMI_WMS_SET_SMSC_ADDRESS,
};
use crate::qrtr::{QrtrEndpoint, QrtrSocket, QMI_SVC_VOICE, QMI_SVC_WMS, QRTR_PORT_CTRL};

/// Maximum number of SIM slots managed by the engine (DSDS).
pub const MAX_SLOTS: usize = 2;

/// Maximum number of concurrent voice calls per SIM slot (3GPP TS 27.007 / Android RIL).
pub const MAX_CALLS_PER_SLOT: usize = 7;

/// Maximum retained outbound SMS records per slot (FIFO ring bound).
pub const MAX_SMS_RECORDS: usize = 64;

/// Maximum hex characters for an SMSC address PDU (12 bytes = 24 hex chars per 3GPP TS 24.011).
pub const MAX_SMSC_PDU_HEX_LEN: usize = 24;

/// Maximum hex characters for a TPDU (255 bytes = 510 hex chars per 3GPP TS 23.040).
pub const MAX_SMS_PDU_HEX_LEN: usize = 510;

/// Voice call states matching Android `IRadioVoice` V3 `Call::STATE_*` values.
#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VoiceCallState {
    Active = 0,
    Holding = 1,
    Dialing = 2,
    Alerting = 3,
    Incoming = 4,
    Waiting = 5,
}

/// Active or pending voice call tracked by `VoiceSmsEngine`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VoiceCall {
    pub index: i32,
    pub state: VoiceCallState,
    pub number: String,
    pub is_mt: bool,
    pub is_emergency: bool,
    pub qmi_call_id: u8,
}

/// Outbound SMS record tracked by `VoiceSmsEngine`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SmsRecord {
    pub message_ref: i32,
    pub smsc_pdu: String,
    pub pdu: String,
    pub retry_count: u8,
}

/// Emergency number safety guarantee.
///
/// Always recognizes international GSM/E911 and Indonesian emergency numbers:
/// `112`, `911`, `110`, `118`, `119`, `113`, `000`, `08`, and `999`.
/// Strips CLIR prefixes (`*31#`, `#31#`), leading `+`, and `-`/space separators.
pub fn is_standard_emergency_number(number: &str) -> bool {
    let mut s = number.trim();
    if let Some(rest) = s.strip_prefix("*31#").or_else(|| s.strip_prefix("#31#")) {
        s = rest.trim();
    }
    if let Some(rest) = s.strip_prefix('+') {
        s = rest;
    }
    let mut normalized = [0u8; 8];
    let mut len = 0usize;
    for b in s.bytes() {
        if b == b'-' || b == b' ' {
            continue;
        }
        if len >= normalized.len() {
            return false;
        }
        normalized[len] = b;
        len += 1;
    }
    matches!(
        &normalized[..len],
        b"112" | b"911" | b"110" | b"118" | b"119" | b"113" | b"000" | b"08" | b"999"
    )
}

/// Decodes an even-length hexadecimal SMS PDU string into raw bytes using NEON SIMD.
///
/// Returns `None` if `hex` has an odd length or contains any non-hexadecimal character.
#[inline]
pub fn hex_decode_pdu(hex: &str) -> Option<Vec<u8>> {
    crate::hw_simd::hex_decode_pdu(hex)
}

/// Encodes raw SMS PDU bytes into an uppercase hexadecimal string using NEON SIMD.
#[inline]
pub fn hex_encode_pdu(bytes: &[u8]) -> String {
    crate::hw_simd::hex_encode_pdu_upper(bytes)
}

#[derive(Debug, Default)]
struct SlotVoiceSmsState {
    calls: Vec<VoiceCall>,
    muted: bool,
    next_message_ref: i32,
    sms_records: Vec<SmsRecord>,
    last_mt_sms_txn: Option<MtSmsTxnEntry>,
    mt_sms_txn_queue: alloc::collections::VecDeque<MtSmsTxnEntry>,
    pending_ussd: Vec<VoiceUssdMessage>,
    ussd_session_active: bool,
    last_call_fail_cause: i32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MtSmsTxnEntry {
    pub transaction_id: u32,
    pub sms_on_ims: bool,
    pub ack_needed: bool,
}

impl SlotVoiceSmsState {
    fn new() -> Self {
        Self {
            calls: Vec::new(),
            muted: false,
            next_message_ref: 0,
            sms_records: Vec::new(),
            last_mt_sms_txn: None,
            mt_sms_txn_queue: alloc::collections::VecDeque::new(),
            pending_ussd: Vec::new(),
            ussd_session_active: false,
            last_call_fail_cause: 16,
        }
    }

    fn allocate_call_index(&self) -> Option<i32> {
        for candidate in 1..=(MAX_CALLS_PER_SLOT as i32) {
            if !self.calls.iter().any(|c| c.index == candidate) {
                return Some(candidate);
            }
        }
        None
    }

    fn allocate_qmi_call_id(&self, preferred: u8) -> u8 {
        if preferred != 0 && !self.calls.iter().any(|c| c.qmi_call_id == preferred) {
            return preferred;
        }
        for candidate in 1..=u8::MAX {
            if !self.calls.iter().any(|c| c.qmi_call_id == candidate) {
                return candidate;
            }
        }
        preferred
    }

    fn hold_active_calls(&mut self) {
        for call in &mut self.calls {
            if call.state == VoiceCallState::Active {
                call.state = VoiceCallState::Holding;
            }
        }
    }
}

/// Pure-OSS state engine for `IRadioVoice` V3 and `IRadioMessaging` V3.
#[derive(Debug)]
pub struct VoiceSmsEngine {
    slots: [SlotVoiceSmsState; MAX_SLOTS],
}

impl Default for VoiceSmsEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl VoiceSmsEngine {
    /// Creates a new `VoiceSmsEngine` with clean call, mute, and SMS state across all slots.
    pub fn new() -> Self {
        Self {
            slots: [SlotVoiceSmsState::new(), SlotVoiceSmsState::new()],
        }
    }

    /// Initiates a mobile-originated (MO) voice call on `slot`.
    ///
    /// Returns the assigned 1-based call index (`1..=7`), or `None` if `slot` is out of
    /// bounds, `number` is empty, or the slot already has 7 concurrent calls.
    pub fn dial(&mut self, slot: usize, number: &str) -> Option<i32> {
        let trimmed = number.trim();
        if trimmed.is_empty() {
            return None;
        }

        let state = self.slots.get_mut(slot)?;
        if state.calls.len() >= MAX_CALLS_PER_SLOT {
            return None;
        }

        let index = state.allocate_call_index()?;
        let qmi_call_id = state.allocate_qmi_call_id(index as u8);
        state.hold_active_calls();

        let call = VoiceCall {
            index,
            state: VoiceCallState::Dialing,
            number: String::from(trimmed),
            is_mt: false,
            is_emergency: is_standard_emergency_number(trimmed),
            qmi_call_id,
        };
        state.calls.push(call);
        Some(index)
    }

    /// Registers a mobile-terminated (MT) incoming or waiting voice call on `slot`.
    ///
    /// Deduplicates by `qmi_call_id` (returning the existing call index if already tracked).
    /// Returns the assigned 1-based call index (`1..=7`), or `None` if `slot` is out of
    /// bounds or the slot already has 7 concurrent calls.
    pub fn incoming_call(&mut self, slot: usize, number: &str, qmi_call_id: u8) -> Option<i32> {
        let state = self.slots.get_mut(slot)?;
        if qmi_call_id != 0 {
            if let Some(existing) = state.calls.iter().find(|c| c.qmi_call_id == qmi_call_id) {
                return Some(existing.index);
            }
        }
        if state.calls.len() >= MAX_CALLS_PER_SLOT {
            return None;
        }

        let index = state.allocate_call_index()?;
        let call_state = if state.calls.is_empty() {
            VoiceCallState::Incoming
        } else {
            VoiceCallState::Waiting
        };

        let trimmed = number.trim();
        state.calls.push(VoiceCall {
            index,
            state: call_state,
            number: String::from(trimmed),
            is_mt: true,
            is_emergency: is_standard_emergency_number(trimmed),
            qmi_call_id,
        });
        Some(index)
    }

    /// Transitions `call_index` on `slot` to `VoiceCallState::Active`, placing any other
    /// currently active call on `VoiceCallState::Holding`.
    ///
    /// Returns `true` if the call was found and answered/activated, or `false` otherwise.
    pub fn answer(&mut self, slot: usize, call_index: i32) -> bool {
        let state = match self.slots.get_mut(slot) {
            Some(s) => s,
            None => return false,
        };

        if !state.calls.iter().any(|c| c.index == call_index) {
            return false;
        }

        for call in &mut state.calls {
            if call.index == call_index {
                call.state = VoiceCallState::Active;
            } else if call.state == VoiceCallState::Active {
                call.state = VoiceCallState::Holding;
            }
        }
        true
    }

    /// Terminates and removes `call_index` on `slot`.
    ///
    /// Returns `true` if a matching call was removed, or `false` if not found or invalid slot.
    pub fn hangup(&mut self, slot: usize, call_index: i32) -> bool {
        let state = match self.slots.get_mut(slot) {
            Some(s) => s,
            None => return false,
        };

        if let Some(pos) = state.calls.iter().position(|c| c.index == call_index) {
            state.calls.remove(pos);
            true
        } else {
            false
        }
    }

    /// Returns the number of live/ongoing calls currently tracked on `slot`.
    pub fn active_calls(&self, slot: usize) -> usize {
        self.slots.get(slot).map_or(0, |s| s.calls.len())
    }

    /// Returns a slice of all tracked calls on `slot` (empty if `slot` is out of bounds).
    pub fn calls(&self, slot: usize) -> &[VoiceCall] {
        self.slots.get(slot).map_or(&[], |s| s.calls.as_slice())
    }

    /// Looks up a single call by `call_index` on `slot`.
    pub fn get_call(&self, slot: usize, call_index: i32) -> Option<&VoiceCall> {
        self.slots
            .get(slot)?
            .calls
            .iter()
            .find(|c| c.index == call_index)
    }

    /// Sets the microphone mute state for `slot`.
    pub fn set_mute(&mut self, slot: usize, muted: bool) {
        if let Some(state) = self.slots.get_mut(slot) {
            state.muted = muted;
        }
    }

    /// Returns the microphone mute state for `slot` (`false` if `slot` is out of bounds).
    pub fn get_mute(&self, slot: usize) -> bool {
        self.slots.get(slot).map_or(false, |s| s.muted)
    }

    /// Returns the last call fail cause (`LastCallFailCause`, default `16` = NORMAL) for `slot`.
    pub fn last_call_fail_cause(&self, slot: usize) -> i32 {
        self.slots.get(slot).map_or(16, |s| s.last_call_fail_cause)
    }

    /// Records the last call fail cause for `slot`.
    pub fn set_last_call_fail_cause(&mut self, slot: usize, cause: i32) {
        if let Some(state) = self.slots.get_mut(slot) {
            state.last_call_fail_cause = cause;
        }
    }

    /// Validates hex-encoded SMS PDUs, records the outbound SMS on `slot`, and returns a
    /// strictly monotonic `message_ref`.
    ///
    /// `smsc_pdu` may be empty (use SIM default SMSC) or valid even-length hex.
    /// `pdu` must be non-empty valid even-length hex.
    pub fn send_sms(&mut self, slot: usize, smsc_pdu: &str, pdu: &str) -> Option<i32> {
        if pdu.is_empty()
            || pdu.len() > MAX_SMS_PDU_HEX_LEN
            || smsc_pdu.len() > MAX_SMSC_PDU_HEX_LEN
        {
            return None;
        }
        if !smsc_pdu.is_empty() && hex_decode_pdu(smsc_pdu).is_none() {
            return None;
        }
        let _decoded = hex_decode_pdu(pdu)?;

        let state = self.slots.get_mut(slot)?;
        let message_ref = state.next_message_ref.checked_add(1)?;
        state.next_message_ref = message_ref;

        if state.sms_records.len() >= MAX_SMS_RECORDS {
            state.sms_records.remove(0);
        }
        state.sms_records.push(SmsRecord {
            message_ref,
            smsc_pdu: String::from(smsc_pdu),
            pdu: String::from(pdu),
            retry_count: 0,
        });
        Some(message_ref)
    }

    /// Returns all recorded outbound SMS messages for `slot`.
    pub fn sms_records(&self, slot: usize) -> &[SmsRecord] {
        self.slots
            .get(slot)
            .map_or(&[], |s| s.sms_records.as_slice())
    }

    /// Rejects an incoming or waiting call on `slot` and removes it from tracking.
    pub fn reject(&mut self, slot: usize, call_index: i32) -> bool {
        let state = match self.slots.get_mut(slot) {
            Some(s) => s,
            None => return false,
        };
        if let Some(pos) = state.calls.iter().position(|c| {
            c.index == call_index
                && matches!(c.state, VoiceCallState::Incoming | VoiceCallState::Waiting)
        }) {
            state.calls.remove(pos);
            true
        } else {
            false
        }
    }

    /// Applies a 3GPP supplementary call management action (`QMI_VOICE_MANAGE_CALLS` `sups_type`).
    ///
    /// - `1`: Release held or waiting calls
    /// - `2`: Release active calls and accept held/waiting call
    /// - `3`: Hold active calls and accept held/waiting call
    /// - `4`: Conference (all holding calls become active)
    /// - `5`: Explicit Call Transfer (clears transferred calls)
    /// - `6`: Separate connection (activates `call_index`, holds others)
    pub fn manage_calls(&mut self, slot: usize, sups_type: u8, call_index: Option<i32>) -> bool {
        let state = match self.slots.get_mut(slot) {
            Some(s) => s,
            None => return false,
        };
        match sups_type {
            VOICE_SUPS_RELEASE_HELD_OR_WAITING => {
                let before = state.calls.len();
                state.calls.retain(|c| {
                    !matches!(c.state, VoiceCallState::Holding | VoiceCallState::Waiting)
                });
                state.calls.len() != before
            }
            VOICE_SUPS_RELEASE_ACTIVE_ACCEPT_HELD_OR_WAITING => {
                state.calls.retain(|c| c.state != VoiceCallState::Active);
                let mut activated = false;
                for c in &mut state.calls {
                    if matches!(c.state, VoiceCallState::Waiting | VoiceCallState::Incoming) {
                        c.state = VoiceCallState::Active;
                        activated = true;
                        break;
                    }
                }
                if !activated {
                    for c in &mut state.calls {
                        if c.state == VoiceCallState::Holding {
                            c.state = VoiceCallState::Active;
                            break;
                        }
                    }
                }
                true
            }
            VOICE_SUPS_HOLD_ACTIVE_ACCEPT_HELD_OR_WAITING => {
                for c in &mut state.calls {
                    if c.state == VoiceCallState::Active {
                        c.state = VoiceCallState::Holding;
                    } else if matches!(
                        c.state,
                        VoiceCallState::Holding | VoiceCallState::Waiting | VoiceCallState::Incoming
                    ) {
                        c.state = VoiceCallState::Active;
                    }
                }
                true
            }
            VOICE_SUPS_CONFERENCE => {
                let mut any = false;
                for c in &mut state.calls {
                    if c.state == VoiceCallState::Holding {
                        c.state = VoiceCallState::Active;
                        any = true;
                    }
                }
                any || state.calls.iter().any(|c| c.state == VoiceCallState::Active)
            }
            VOICE_SUPS_ECT => {
                state.calls.clear();
                true
            }
            VOICE_SUPS_SEPARATE_CONN => {
                let Some(target_idx) = call_index else {
                    return false;
                };
                if !state.calls.iter().any(|c| c.index == target_idx) {
                    return false;
                }
                for c in &mut state.calls {
                    if c.index == target_idx {
                        c.state = VoiceCallState::Active;
                    } else if c.state == VoiceCallState::Active {
                        c.state = VoiceCallState::Holding;
                    }
                }
                true
            }
            _ => false,
        }
    }

    /// Synchronizes tracked calls on `slot` from a decoded QMI Voice
    /// `ALL_CALL_STATUS_IND` (`0x002E`) or `GET_ALL_CALL_INFO` (`0x002F`) payload.
    pub fn sync_qmi_calls(&mut self, slot: usize, qmi_calls: &[QmiVoiceCallInfo]) -> bool {
        let Some(state) = self.slots.get_mut(slot) else {
            return false;
        };

        // Remove calls that are no longer present or have transitioned to Disconnecting/End.
        state.calls.retain(|existing| {
            qmi_calls
                .iter()
                .any(|q| q.call_id == existing.qmi_call_id && !q.is_ended)
        });

        for q in qmi_calls {
            if q.is_ended {
                continue;
            }
            let Some(new_state) = q.state else {
                continue;
            };
            if let Some(existing) = state.calls.iter_mut().find(|c| c.qmi_call_id == q.call_id) {
                existing.state = new_state;
                existing.is_mt = q.is_mt;
                existing.is_emergency = q.is_emergency || is_standard_emergency_number(&q.number);
                if !q.number.is_empty() {
                    existing.number = q.number.clone();
                }
            } else if state.calls.len() < MAX_CALLS_PER_SLOT {
                if let Some(index) = state.allocate_call_index() {
                    state.calls.push(VoiceCall {
                        index,
                        state: new_state,
                        number: q.number.clone(),
                        is_mt: q.is_mt,
                        is_emergency: q.is_emergency || is_standard_emergency_number(&q.number),
                        qmi_call_id: q.call_id,
                    });
                }
            }
        }
        true
    }

    /// Records an incoming MT SMS transaction on `slot` in strict FIFO order
    /// for `QMI_WMS_SEND_ACK` (preserving every segment in multipart/burst OTPs).
    pub fn record_mt_sms_txn_ex(
        &mut self,
        slot: usize,
        transaction_id: u32,
        sms_on_ims: bool,
        ack_needed: bool,
    ) {
        if let Some(state) = self.slots.get_mut(slot) {
            if state.mt_sms_txn_queue.len() >= 32 {
                state.mt_sms_txn_queue.pop_front();
            }
            let entry = MtSmsTxnEntry {
                transaction_id,
                sms_on_ims,
                ack_needed,
            };
            state.mt_sms_txn_queue.push_back(entry);
            state.last_mt_sms_txn = Some(entry);
        }
    }

    pub fn record_mt_sms_txn(&mut self, slot: usize, transaction_id: u32) {
        self.record_mt_sms_txn_ex(slot, transaction_id, false, true);
    }

    /// Pops the oldest pending MT SMS transaction entry for `slot` (FIFO), falling back
    /// to `last_mt_sms_txn` if Android retries an ACK.
    pub fn pop_mt_sms_txn_ex(&mut self, slot: usize) -> Option<MtSmsTxnEntry> {
        let state = self.slots.get_mut(slot)?;
        state.mt_sms_txn_queue.pop_front().or(state.last_mt_sms_txn)
    }

    pub fn pop_mt_sms_txn(&mut self, slot: usize) -> Option<u32> {
        self.pop_mt_sms_txn_ex(slot).map(|e| e.transaction_id)
    }

    /// Returns the most recent MT SMS `transaction_id` received on `slot`.
    pub fn last_mt_sms_txn(&self, slot: usize) -> Option<u32> {
        self.slots.get(slot)?.last_mt_sms_txn.map(|e| e.transaction_id)
    }

    /// Queues a decoded USSD payload for `slot` (bounded FIFO, max 16 entries).
    pub fn push_ussd(&mut self, slot: usize, msg: VoiceUssdMessage) {
        if let Some(state) = self.slots.get_mut(slot) {
            state.ussd_session_active = msg.mode_type == 1;
            if state.pending_ussd.len() >= 16 {
                state.pending_ussd.remove(0);
            }
            state.pending_ussd.push(msg);
        }
    }

    /// Returns whether an interactive USSD session (`REQUEST`) is currently active on `slot`.
    pub fn is_ussd_session_active(&self, slot: usize) -> bool {
        self.slots
            .get(slot)
            .map(|s| s.ussd_session_active)
            .unwrap_or(false)
    }

    /// Clears the interactive USSD session flag on `slot`.
    pub fn clear_ussd_session(&mut self, slot: usize) {
        if let Some(state) = self.slots.get_mut(slot) {
            state.ussd_session_active = false;
        }
    }

    /// Pops the oldest queued USSD payload for `slot`.
    pub fn pop_ussd(&mut self, slot: usize) -> Option<VoiceUssdMessage> {
        let state = self.slots.get_mut(slot)?;
        if state.pending_ussd.is_empty() {
            None
        } else {
            Some(state.pending_ussd.remove(0))
        }
    }

    /// Dispatches a decoded QMI Voice (`0x09`) response or indication into `VoiceSmsEngine`
    /// and pushes `IndicationKind::CallStateChanged` or `IndicationKind::Ussd` when applicable.
    pub fn handle_voice_qmi_frame(
        &mut self,
        slot: usize,
        msg_id: u16,
        ctrl_flags: u8,
        payload: &[u8],
        indications: &mut IndicationQueue,
    ) -> bool {
        if ctrl_flags != QMI_CTRL_IND && ctrl_flags != QMI_CTRL_RESP {
            return false;
        }
        match msg_id {
            QMI_VOICE_ALL_CALL_STATUS_IND | QMI_VOICE_GET_ALL_CALL_INFO => {
                // Capture QMI call_end_reason array (TLV 0x20 on ALL_CALL_STATUS_IND)
                if msg_id == QMI_VOICE_ALL_CALL_STATUS_IND {
                    if let Some(cer_tlv) = find_tlv(payload, 0x20) {
                        if !cer_tlv.is_empty() {
                            let cnt = cer_tlv[0] as usize;
                            let mut off = 1usize;
                            for _ in 0..cnt {
                                if off + 3 > cer_tlv.len() {
                                    break;
                                }
                                let raw_reason = u16::from_le_bytes([cer_tlv[off + 1], cer_tlv[off + 2]]);
                                let ril_cause = crate::sim_ext::map_qmi_call_end_reason_to_ril(raw_reason);
                                self.set_last_call_fail_cause(slot, ril_cause);
                                off += 3;
                            }
                        }
                    }
                }
                if let Some(qmi_calls) = decode_voice_all_call_status(msg_id, payload) {
                    if self.sync_qmi_calls(slot, &qmi_calls) {
                        indications.push(RildIndication::new(
                            IndicationKind::CallStateChanged,
                            slot as i32,
                            self.active_calls(slot) as i32,
                            0,
                        ));
                        return true;
                    }
                }
                false
            }
            QMI_VOICE_DIAL_CALL => {
                if let Ok(qmi_call_id) = decode_voice_call_id_resp(payload) {
                    if let Some(state) = self.slots.get_mut(slot) {
                        if let Some(c) = state.calls.iter_mut().rev().find(|c| !c.is_mt) {
                            c.qmi_call_id = qmi_call_id;
                        }
                    }
                    return true;
                }
                false
            }
            QMI_VOICE_USSD_IND
            | QMI_VOICE_USSD_RELEASE_IND
            | QMI_VOICE_ORIG_USSD
            | QMI_VOICE_ORIG_USSD_NO_WAIT_IND => {
                let qmi_res = parse_qmi_result(payload);
                let failure_cause = decode_voice_ussd_failure_cause(payload);
                if let Some(ussd) = decode_voice_ussd(msg_id, payload) {
                    let mode_type = ussd.mode_type;
                    let msg_len = ussd.message.len() as i32;
                    crate::ffi::log_rild(&format!(
                        "VOICE USSD slot={} msg=0x{:04X} mode={} dcs={} len={} res={:?} cause={:?}",
                        slot, msg_id, mode_type, ussd.dcs, msg_len, qmi_res, failure_cause
                    ));
                    self.push_ussd(slot, ussd);
                    indications.push(RildIndication::new(
                        IndicationKind::Ussd,
                        slot as i32,
                        mode_type,
                        msg_len,
                    ));
                    return true;
                }
                crate::ffi::log_rild(&format!(
                    "VOICE USSD slot={} msg=0x{:04X} undecoded len={} res={:?} cause={:?}",
                    slot,
                    msg_id,
                    payload.len(),
                    qmi_res,
                    failure_cause
                ));
                false
            }
            QMI_VOICE_ANSWER_USSD => {
                let qmi_res = parse_qmi_result(payload);
                let failure_cause = decode_voice_ussd_failure_cause(payload);
                crate::ffi::log_rild(&format!(
                    "VOICE ANSWER_USSD slot={} res={:?} cause={:?}",
                    slot, qmi_res, failure_cause
                ));
                if let Some((res, err)) = qmi_res {
                    if res != QMI_RESULT_SUCCESS {
                        let mode_type = map_voice_ussd_error_mode(err, failure_cause);
                        self.push_ussd(
                            slot,
                            VoiceUssdMessage {
                                mode_type,
                                dcs: VOICE_USSD_DCS_ASCII,
                                message: String::new(),
                            },
                        );
                        indications.push(RildIndication::new(
                            IndicationKind::Ussd,
                            slot as i32,
                            mode_type,
                            0,
                        ));
                    }
                }
                true
            }
            _ => false,
        }
    }

    /// Dispatches a decoded QMI WMS (`0x05`) response or indication into `VoiceSmsEngine`,
    /// pushing MT SMS PDUs into `MtSmsPduQueue` and `IndicationKind::NewSms` into
    /// `IndicationQueue`.
    pub fn handle_wms_qmi_frame(
        &mut self,
        slot: usize,
        msg_id: u16,
        ctrl_flags: u8,
        payload: &[u8],
        indications: &mut IndicationQueue,
        mt_sms_queue: &mut MtSmsPduQueue,
    ) -> bool {
        if ctrl_flags == QMI_CTRL_RESP {
            if let Some((res, err)) = parse_qmi_result(payload) {
                crate::ffi::log_rild(&format!(
                    "WMS RESP slot={} msg=0x{:04X} res={} err=0x{:04X}",
                    slot, msg_id, res, err
                ));
            } else {
                crate::ffi::log_rild(&format!(
                    "WMS RESP slot={} msg=0x{:04X} (no TLV 0x02, len={})",
                    slot,
                    msg_id,
                    payload.len()
                ));
            }
            return true;
        }
        if ctrl_flags == QMI_CTRL_IND && msg_id == QMI_WMS_EVENT_REPORT_IND {
            if let Some(mt) = decode_wms_event_report_ind(payload) {
                crate::ffi::log_rild(&format!(
                    "WMS MT SMS slot={} txn={} fmt=0x{:02X} ims={} ack={} len={}",
                    slot,
                    mt.transaction_id,
                    mt.format,
                    mt.sms_on_ims,
                    mt.ack_needed,
                    mt.raw_pdu.len()
                ));
                self.record_mt_sms_txn_ex(slot, mt.transaction_id, mt.sms_on_ims, mt.ack_needed);
                let rec = MtSmsRecord::new(
                    slot as i32,
                    mt.transaction_id,
                    &mt.raw_pdu,
                    mt.hex_pdu.as_bytes(),
                );
                mt_sms_queue.push(rec);
                indications.push(RildIndication::new(
                    IndicationKind::NewSms,
                    slot as i32,
                    mt.transaction_id as i32,
                    mt.raw_pdu.len() as i32,
                ));
                return true;
            }
        }
        false
    }
}

// ---------------------------------------------------------------------------
// QMI Voice (Service 0x09) & QMI WMS (Service 0x05) Wire Codecs & QRTR Helpers
// ---------------------------------------------------------------------------

// QMI Voice (0x09) Message IDs
pub const QMI_VOICE_IND_REGISTER: u16 = 0x0003;
pub const QMI_VOICE_DIAL_CALL: u16 = 0x0020;
pub const QMI_VOICE_END_CALL: u16 = 0x0021;
pub const QMI_VOICE_ANSWER_CALL: u16 = 0x0022;
pub const QMI_VOICE_START_CONT_DTMF: u16 = 0x0029;
pub const QMI_VOICE_STOP_CONT_DTMF: u16 = 0x002A;
pub const QMI_VOICE_ALL_CALL_STATUS_IND: u16 = 0x002E;
pub const QMI_VOICE_GET_ALL_CALL_INFO: u16 = 0x002F;
pub const QMI_VOICE_MANAGE_CALLS: u16 = 0x0031;

// QMI Voice Call Types & Supplementary Service Actions
pub const VOICE_CALL_TYPE_VOICE: u8 = 0x00;
pub const VOICE_CALL_TYPE_EMERGENCY: u8 = 0x09;
pub const VOICE_EMERGENCY_CAT_DEFAULT: u8 = 0x01;
pub const VOICE_ANSWER_REJECT_FLAG: u8 = 0x01;

pub const VOICE_SUPS_RELEASE_HELD_OR_WAITING: u8 = 0x01;
pub const VOICE_SUPS_RELEASE_ACTIVE_ACCEPT_HELD_OR_WAITING: u8 = 0x02;
pub const VOICE_SUPS_HOLD_ACTIVE_ACCEPT_HELD_OR_WAITING: u8 = 0x03;
pub const VOICE_SUPS_CONFERENCE: u8 = 0x04;
pub const VOICE_SUPS_ECT: u8 = 0x05;
pub const VOICE_SUPS_SEPARATE_CONN: u8 = 0x06;

// QMI WMS (0x05) Message IDs & Constants (binary-verified SM8735 libqcrilNrSmsModule.so)
pub const QMI_WMS_SET_EVENT_REPORT: u16 = 0x0001;
pub const QMI_WMS_EVENT_REPORT_IND: u16 = 0x0001;
pub const QMI_WMS_RAW_SEND: u16 = 0x0020;
pub const QMI_WMS_SET_ROUTES: u16 = 0x0032;
pub const QMI_WMS_SEND_ACK: u16 = 0x0037;
pub const QMI_WMS_IND_REGISTER: u16 = 0x0047;
pub const QMI_WMS_BIND_SUBSCRIPTION: u16 = 0x004C;

pub const WMS_FORMAT_GW_PP: u8 = 0x06;
pub const WMS_DOMAIN_GW: u8 = 0x01;
pub const WMS_ROUTE_STORAGE_UIM: u8 = 0x00;
pub const WMS_ROUTE_STORAGE_NONE: u8 = 0xFF;
pub const WMS_ROUTE_ACTION_STORE_AND_NOTIFY: u8 = 0x01;
pub const WMS_ROUTE_ACTION_TRANSFER_ONLY: u8 = 0x02;
pub const WMS_ROUTE_ACTION_TRANSFER_AND_ACK: u8 = WMS_ROUTE_ACTION_TRANSFER_ONLY;

/// Android AIDL `RadioError` constants for SMS FFI reporting.
pub const RADIO_ERROR_NONE: i32 = 0;
pub const RADIO_ERROR_GENERIC_FAILURE: i32 = 2;
pub const RADIO_ERROR_SMS_SEND_FAIL_RETRY: i32 = 10;
pub const RADIO_ERROR_FDN_CHECK_FAILURE: i32 = 14;
pub const RADIO_ERROR_INVALID_ARGUMENTS: i32 = 44;

const WMS_LOOKUP_TIMEOUT_MS: i32 = 500;
const WMS_BIND_TIMEOUT_MS: i32 = 500;
const WMS_BIND_BACKOFF_MS: u32 = 500;
const WMS_BIND_MAX_RETRIES: usize = 10;
const WMS_WAIT_TIMEOUT_MS: i32 = 3_000;
/// 3GPP TR1M timer (60 seconds).
const WMS_RAW_SEND_TIMEOUT_MS: i32 = 60_000;
const WMS_QRTR_RX_BUF_SIZE: usize = 2048;

/// Options for `QMI_WMS_RAW_SEND` (`0x0020`) covering CS (`sendSms`, `sendSmsExpectMore`)
/// and IMS (`sendImsSms`) modes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct WmsRawSendOptions {
    /// `true` for `sendImsSms` (`TLV 0x13 = 0x01`), `false` for CS (`TLV 0x13 = 0x00`).
    pub sms_on_ims: bool,
    /// `true` for `sendSmsExpectMore` (`TLV 0x12 = 5`, `TLV 0x17 = 1`).
    pub expect_more: bool,
    /// `true` when retrying an IMS SMS (`TLV 0x14 = 1`, `TLV 0x15 = message_ref` when `> 0`).
    pub retry: bool,
    /// Previous message reference for IMS retry (`TLV 0x15: u32 LE`).
    pub message_ref: u32,
}

/// Decoded SMSC address from `QMI_WMS_GET_SMSC_ADDRESS` (`0x0034`) `TLV 0x01`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WmsSmscAddress {
    pub addr_type: String,
    pub digits: String,
}

/// Decoded `QMI_WMS_RAW_SEND_RESP` (`0x0020`) fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct WmsRawSendResp {
    pub qmi_result: u16,
    pub qmi_error: u16,
    pub message_id: Option<u16>,
    pub cause_code: Option<u16>,
    pub error_class: Option<u8>,
    pub rp_cause: Option<u16>,
    pub tp_cause: Option<u8>,
    /// `TLV 0x13` error type (`0x00` = TEMPORARY for `QMI_ERR 0x0038`).
    pub error_type: Option<u8>,
}

/// Outcome of an outbound SMS send operation for Android `IRadioMessaging::sendSmsResponse`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SmsSendOutcome {
    pub message_ref: i32,
    pub radio_error: i32,
    pub error_code: i32,
}

/// Decoded call entry from `QMI_VOICE_ALL_CALL_STATUS_IND` (`0x002E`) or
/// `QMI_VOICE_GET_ALL_CALL_INFO` (`0x002F`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QmiVoiceCallInfo {
    pub call_id: u8,
    pub state: Option<VoiceCallState>,
    pub is_ended: bool,
    pub is_emergency: bool,
    pub is_mt: bool,
    pub number: String,
}

/// Decoded MT SMS from `QMI_WMS_EVENT_REPORT_IND` (`0x0001`) TLV `0x11`
/// (`transfer_route_mt_message`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WmsMtMessage {
    pub ack_needed: bool,
    pub sms_on_ims: bool,
    pub transaction_id: u32,
    pub format: u8,
    pub raw_pdu: Vec<u8>,
    pub hex_pdu: String,
}

#[inline]
fn next_txn(counter: &mut u16) -> u16 {
    let txn = *counter;
    *counter = counter.wrapping_add(1);
    if *counter == 0 {
        *counter = 1;
    }
    txn
}

// --- QMI Voice (0x09) Encoders & Decoders ---

/// Encode `QMI_VOICE_IND_REGISTER` (`0x0003`) request.
pub fn encode_voice_ind_register(txn: u16, enable: bool) -> Vec<u8> {
    let flag = u8::from(enable);
    let mut b = TlvBuilder::new_request(txn, QMI_VOICE_IND_REGISTER, 16);
    b.push_u8(0x10, flag); // reg_dtmf_events
    b.push_u8(0x12, flag); // reg_sup_svc_notif_events
    b.push_u8(0x13, flag); // reg_call_events (all_call_status)
    b.push_u8(0x15, flag); // reg_speech_codec_events
    b.finish()
}

/// Encode `QMI_VOICE_DIAL_CALL` (`0x0020`) request.
///
/// For emergency calls, encodes TLV `0x10 = 9` (`VOICE_CALL_TYPE_EMERGENCY`)
/// and TLV `0x14 = 1` (emergency category).
pub fn encode_voice_dial_call(txn: u16, number: &str, emergency: bool) -> Vec<u8> {
    let mut b = TlvBuilder::new_request(txn, QMI_VOICE_DIAL_CALL, 3 + number.len() + 8);
    b.push_str(0x01, number);
    if emergency {
        b.push_u8(0x10, VOICE_CALL_TYPE_EMERGENCY);
        b.push_u8(0x14, VOICE_EMERGENCY_CAT_DEFAULT);
    } else {
        b.push_u8(0x10, VOICE_CALL_TYPE_VOICE);
    }
    b.finish()
}

/// Encode `QMI_VOICE_END_CALL` (`0x0021`) request.
pub fn encode_voice_end_call(txn: u16, call_id: u8) -> Vec<u8> {
    let mut b = TlvBuilder::new_request(txn, QMI_VOICE_END_CALL, 4);
    b.push_u8(0x01, call_id);
    b.finish()
}

/// Encode `QMI_VOICE_ANSWER_CALL` (`0x0022`) request.
///
/// When `reject` is `true`, appends TLV `0x15 = 1` to reject the incoming call.
pub fn encode_voice_answer_call(txn: u16, call_id: u8, reject: bool) -> Vec<u8> {
    let mut b = TlvBuilder::new_request(txn, QMI_VOICE_ANSWER_CALL, 8);
    b.push_u8(0x01, call_id);
    if reject {
        b.push_u8(0x15, VOICE_ANSWER_REJECT_FLAG);
    }
    b.finish()
}

/// Encode `QMI_VOICE_START_CONT_DTMF` (`0x0029`) request.
pub fn encode_voice_start_cont_dtmf(txn: u16, call_id: u8, digit: u8) -> Vec<u8> {
    let mut b = TlvBuilder::new_request(txn, QMI_VOICE_START_CONT_DTMF, 5);
    b.push_raw(0x01, &[call_id, digit]);
    b.finish()
}

/// Encode `QMI_VOICE_STOP_CONT_DTMF` (`0x002A`) request.
pub fn encode_voice_stop_cont_dtmf(txn: u16, call_id: u8) -> Vec<u8> {
    let mut b = TlvBuilder::new_request(txn, QMI_VOICE_STOP_CONT_DTMF, 4);
    b.push_u8(0x01, call_id);
    b.finish()
}

/// Encode `QMI_VOICE_GET_ALL_CALL_INFO` (`0x002F`) request.
pub fn encode_voice_get_all_call_info(txn: u16) -> Vec<u8> {
    TlvBuilder::new_request(txn, QMI_VOICE_GET_ALL_CALL_INFO, 0).finish()
}

/// Encode `QMI_VOICE_MANAGE_CALLS` (`0x0031`) request.
pub fn encode_voice_manage_calls(txn: u16, sups_type: u8, call_id: Option<u8>) -> Vec<u8> {
    let mut b = TlvBuilder::new_request(txn, QMI_VOICE_MANAGE_CALLS, 8);
    b.push_u8(0x01, sups_type);
    if let Some(id) = call_id {
        if id != 0 {
            b.push_u8(0x10, id);
        }
    }
    b.finish()
}

/// Decode `call_id` from `QMI_VOICE_DIAL_CALL` / `END_CALL` / `ANSWER_CALL` response.
pub fn decode_voice_call_id_resp(payload: &[u8]) -> Result<u8, u16> {
    let (res, err) = parse_qmi_result(payload).ok_or(QMI_ERR_MALFORMED_MSG)?;
    if res != QMI_RESULT_SUCCESS {
        return Err(err);
    }
    if let Some(tlv) = find_tlv(payload, 0x10).or_else(|| find_tlv(payload, 0x01)) {
        if let Some(&call_id) = tlv.first() {
            return Ok(call_id);
        }
    }
    Err(QMI_ERR_MALFORMED_MSG)
}

#[inline]
fn map_qmi_call_state(raw_state: u8) -> (Option<VoiceCallState>, bool) {
    // Matches Qualcomm `call_state_enum_v02`:
    // 0x01 ORIGINATION, 0x02 INCOMING, 0x03 CONVERSATION, 0x04 CC_IN_PROGRESS,
    // 0x05 ALERTING, 0x06 HOLD, 0x07 WAITING, 0x08 DISCONNECTING, 0x09 END, 0x0A SETUP.
    match raw_state {
        0x01 => (Some(VoiceCallState::Dialing), false),
        0x02 => (Some(VoiceCallState::Incoming), false),
        0x03 => (Some(VoiceCallState::Active), false),
        0x04 => (Some(VoiceCallState::Dialing), false),
        0x05 => (Some(VoiceCallState::Alerting), false),
        0x06 => (Some(VoiceCallState::Holding), false),
        0x07 => (Some(VoiceCallState::Waiting), false),
        0x08 => (None, true),
        0x09 => (None, true),
        0x0A => (Some(VoiceCallState::Incoming), false),
        _ => (None, false),
    }
}

/// Decode `QMI_VOICE_ALL_CALL_STATUS_IND` (`0x002E`) or `QMI_VOICE_GET_ALL_CALL_INFO` (`0x002F`).
pub fn decode_voice_all_call_status(msg_id: u16, payload: &[u8]) -> Option<Vec<QmiVoiceCallInfo>> {
    if msg_id == QMI_VOICE_GET_ALL_CALL_INFO {
        if let Some((res, _)) = parse_qmi_result(payload) {
            if res != QMI_RESULT_SUCCESS {
                return None;
            }
        }
    }

    let (call_info_tag, num_info_tag) = if msg_id == QMI_VOICE_ALL_CALL_STATUS_IND {
        (0x01, 0x10)
    } else {
        (0x10, 0x11)
    };

    let call_tlv = find_tlv(payload, call_info_tag)?;
    if call_tlv.is_empty() {
        return None;
    }
    let count = call_tlv[0] as usize;
    let mut out = Vec::with_capacity(count);
    let mut off = 1usize;

    for _ in 0..count {
        if off + 7 > call_tlv.len() {
            return None;
        }
        let call_id = call_tlv[off];
        let raw_state = call_tlv[off + 1];
        let call_type = call_tlv[off + 2];
        let direction = call_tlv[off + 3];
        // off + 4 = mode, off + 5 = is_mpty, off + 6 = als
        off += 7;

        let is_mt = direction == 0x02;
        // Skip IMS/VoLTE/ViLTE IP calls (verified from SM8735 libqcrilNrVoiceModule.so
        // qcril_qmi_voice_set_domain_elab_from_call_type @ 0xb0950: 0x02=VOICE_IP, 0x03=VT,
        // 0x0B=EMERGENCY_IP, 0x0D=EMERGENCY_VT) so RadioVoice CS call tracker does not collide
        // with imsdaemon_yasvara / YasvaraImsService.
        if matches!(call_type, 0x02 | 0x03 | 0x0B | 0x0D) {
            continue;
        }
        let is_emergency = call_type == VOICE_CALL_TYPE_EMERGENCY;
        let (state, is_ended) = map_qmi_call_state(raw_state);

        out.push(QmiVoiceCallInfo {
            call_id,
            state,
            is_ended,
            is_emergency,
            is_mt,
            number: String::new(),
        });
    }

    // Parse optional remote_party_number array TLV.
    if let Some(num_tlv) = find_tlv(payload, num_info_tag) {
        if !num_tlv.is_empty() {
            let num_count = num_tlv[0] as usize;
            let mut noff = 1usize;
            for _ in 0..num_count {
                if noff + 3 > num_tlv.len() {
                    break;
                }
                let call_id = num_tlv[noff];
                let _pi = num_tlv[noff + 1];
                let nlen = num_tlv[noff + 2] as usize;
                noff += 3;
                if noff + nlen > num_tlv.len() {
                    break;
                }
                if let Ok(num_str) = core::str::from_utf8(&num_tlv[noff..noff + nlen]) {
                    if let Some(entry) = out.iter_mut().find(|c| c.call_id == call_id) {
                        entry.number = String::from(num_str);
                    }
                }
                noff += nlen;
            }
        }
    }

    Some(out)
}

// --- QMI WMS (0x05) Encoders & Decoders ---

/// Encode `QMI_WMS_BIND_SUBSCRIPTION` (`0x004C`) request.
/// `TLV 0x01` = 1-byte `u8` (`slot`: `0 = PRIMARY`, `1 = SECONDARY`).
pub fn encode_wms_bind_subscription(txn: u16, slot: u8) -> Vec<u8> {
    let mut b = TlvBuilder::new_request(txn, QMI_WMS_BIND_SUBSCRIPTION, 4);
    b.push_u8(0x01, slot);
    b.finish()
}

/// Encode `QMI_WMS_SET_ROUTES` (`0x0032`) request for 3GPP GW Point-to-Point MT SMS.
///
/// `TLV 0x01`: `u16 LE = 6` count prefix + 6 entries x 4 bytes:
/// - Classes 0, 1, 3, 4, 5: `type=0x00`, `storage=0xFF` (`STORAGE_NONE`), `value=0x02` (`TRANSFER_ONLY`)
/// - Class 2: `type=0x00`, `storage=0x00` (`STORAGE_UIM`), `value=0x01` (`STORE_AND_NOTIFY`)
///
/// `TLV 0x10`: `0x01` (`transfer_status_report`).
pub fn encode_wms_set_routes(txn: u16) -> Vec<u8> {
    let mut routes = Vec::with_capacity(2 + 6 * 4);
    routes.extend_from_slice(&6u16.to_le_bytes());
    for class in 0u8..=5u8 {
        routes.push(0x00); // message_type = Point-to-Point
        routes.push(class);
        if class == 0x02 {
            routes.push(WMS_ROUTE_STORAGE_UIM);
            routes.push(WMS_ROUTE_ACTION_STORE_AND_NOTIFY);
        } else {
            routes.push(WMS_ROUTE_STORAGE_NONE);
            routes.push(WMS_ROUTE_ACTION_TRANSFER_ONLY);
        }
    }

    let mut b = TlvBuilder::new_request(txn, QMI_WMS_SET_ROUTES, 3 + routes.len() + 4);
    b.push_raw(0x01, &routes);
    b.push_u8(0x10, 0x01); // transfer_status_report
    b.finish()
}

/// Encode `QMI_WMS_SET_EVENT_REPORT` (`0x0001`) request (`TLV 0x10`, `0x11`, `0x12`).
pub fn encode_wms_set_event_report(txn: u16, enable: bool) -> Vec<u8> {
    let flag = u8::from(enable);
    let mut b = TlvBuilder::new_request(txn, QMI_WMS_SET_EVENT_REPORT, 12);
    b.push_u8(0x10, flag);
    b.push_u8(0x11, flag);
    b.push_u8(0x12, flag);
    b.finish()
}

/// Encode `QMI_WMS_INDICATION_REGISTER` (`0x0047`) request (`TLV 0x10`, `0x11`, `0x13`, `0x15`).
pub fn encode_wms_ind_register(txn: u16, enable: bool) -> Vec<u8> {
    let flag = u8::from(enable);
    let mut b = TlvBuilder::new_request(txn, QMI_WMS_IND_REGISTER, 16);
    b.push_u8(0x10, flag);
    b.push_u8(0x11, flag);
    b.push_u8(0x13, flag);
    b.push_u8(0x15, flag);
    b.finish()
}

/// Encode `QMI_WMS_RAW_SEND` (`0x0020`) request with CS/IMS options using format `6` (`GW_PP`)
/// and `crate::hw_simd::hex_decode_pdu`.
///
/// - Always emits `TLV 0x13` (`u8 sms_on_ims`: `0x00` CS, `0x01` IMS).
/// - For CS `sendSmsExpectMore`: emits `TLV 0x12` (`u8 link_timer = 5`) and `TLV 0x17` (`u32 LE = 1`).
/// - For normal CS `sendSms`: emits `TLV 0x17` (`u32 LE = 0`).
/// - For IMS retries (`retry && message_ref > 0`): emits `TLV 0x14` (`u8 = 1`) and `TLV 0x15` (`u32 LE = message_ref`).
pub fn encode_wms_raw_send_hex_ex(
    txn: u16,
    smsc_pdu: &str,
    pdu: &str,
    opts: WmsRawSendOptions,
) -> Option<Vec<u8>> {
    if pdu.is_empty() || pdu.len() > MAX_SMS_PDU_HEX_LEN || smsc_pdu.len() > MAX_SMSC_PDU_HEX_LEN {
        return None;
    }
    let tpdu_bytes = crate::hw_simd::hex_decode_pdu(pdu)?;
    let mut raw = Vec::with_capacity(1 + MAX_SMSC_PDU_HEX_LEN / 2 + tpdu_bytes.len());
    if smsc_pdu.is_empty() {
        raw.push(0x00); // Empty SMSC address (use SIM default)
    } else {
        let smsc_bytes = crate::hw_simd::hex_decode_pdu(smsc_pdu)?;
        raw.extend_from_slice(&smsc_bytes);
    }
    raw.extend_from_slice(&tpdu_bytes);

    let pdu_len = raw.len().min((u16::MAX as usize) - 3);
    let mut val = Vec::with_capacity(3 + pdu_len);
    val.push(WMS_FORMAT_GW_PP);
    val.extend_from_slice(&(pdu_len as u16).to_le_bytes());
    val.extend_from_slice(&raw[..pdu_len]);

    let mut b = TlvBuilder::new_request(txn, QMI_WMS_RAW_SEND, 3 + val.len() + 24);
    b.push_raw(0x01, &val);
    if !opts.sms_on_ims && opts.expect_more {
        b.push_u8(0x12, 5); // link_timer = 5
    }
    b.push_u8(0x13, u8::from(opts.sms_on_ims)); // sms_on_ims
    if opts.sms_on_ims && opts.retry && opts.message_ref > 0 {
        b.push_u8(0x14, 1); // retry_message = 1
        b.push_raw(0x15, &opts.message_ref.to_le_bytes()); // retry_message_id (u32 LE)
    }
    if !opts.sms_on_ims {
        b.push_raw(0x17, &u32::from(opts.expect_more).to_le_bytes()); // more_messages (u32 LE)
    }
    Some(b.finish())
}

/// Encode normal CS `QMI_WMS_RAW_SEND` (`0x0020`) request using format `6` (`GW_PP`).
pub fn encode_wms_raw_send_hex(txn: u16, smsc_pdu: &str, pdu: &str) -> Option<Vec<u8>> {
    encode_wms_raw_send_hex_ex(txn, smsc_pdu, pdu, WmsRawSendOptions::default())
}

/// Encode `QMI_WMS_SEND_ACK` (`0x0037`) request with `sms_on_ims` flag.
///
/// - `TLV 0x01` (6 bytes): `u32 LE txn_id`, `u8 protocol = 0x01` (3GPP), `u8 success`.
/// - When `!success`: encodes `[rp_cause, tp_cause]` in `TLV 0x11` (never `TLV 0x10`),
///   where `rp_cause = if fail_cause == 0xD3 { 0x16 } else { 0x6F }`, `tp_cause = fail_cause as u8`.
///   Omitted completely when `success == true`.
/// - Always includes `TLV 0x12` (`u8 sms_on_ims`).
pub fn encode_wms_send_ack_ex(
    txn: u16,
    transaction_id: u32,
    success: bool,
    fail_cause: Option<u16>,
    sms_on_ims: bool,
) -> Vec<u8> {
    let mut ack = [0u8; 6];
    ack[0..4].copy_from_slice(&transaction_id.to_le_bytes());
    ack[4] = WMS_DOMAIN_GW; // 0x01 = 3GPP
    ack[5] = u8::from(success);

    let mut b = TlvBuilder::new_request(txn, QMI_WMS_SEND_ACK, 20);
    b.push_raw(0x01, &ack);
    if !success {
        let fc = fail_cause.unwrap_or(0xFF);
        let rp_cause: u8 = if fc == 0x00D3 { 0x16 } else { 0x6F };
        let tp_cause: u8 = fc as u8;
        b.push_raw(0x11, &[rp_cause, tp_cause]);
    }
    b.push_u8(0x12, u8::from(sms_on_ims));
    b.finish()
}

/// Encode CS `QMI_WMS_SEND_ACK` (`0x0037`) request (`sms_on_ims = false`).
pub fn encode_wms_send_ack(
    txn: u16,
    transaction_id: u32,
    success: bool,
    fail_cause: Option<u16>,
) -> Vec<u8> {
    encode_wms_send_ack_ex(txn, transaction_id, success, fail_cause, false)
}

/// Encode `QMI_WMS_GET_SMSC_ADDRESS` (`0x0034`) request (empty TLV payload).
pub fn encode_wms_get_smsc_address(txn: u16) -> Vec<u8> {
    TlvBuilder::new_request(txn, QMI_WMS_GET_SMSC_ADDRESS, 0).finish()
}

/// Decode `QMI_WMS_GET_SMSC_ADDRESS` (`0x0034`) response `TLV 0x01`:
/// 3-byte fixed ASCII `type[3]` + `u8 len` + `digits[len]`.
pub fn decode_wms_get_smsc_address(payload: &[u8]) -> Option<WmsSmscAddress> {
    if let Some((res, _)) = parse_qmi_result(payload) {
        if res != QMI_RESULT_SUCCESS {
            return None;
        }
    }
    let val = find_tlv(payload, 0x01)?;
    if val.len() < 4 {
        return None;
    }
    let addr_type = core::str::from_utf8(&val[0..3]).ok()?;
    let digits_len = val[3] as usize;
    let digits_end = 4usize.checked_add(digits_len)?;
    if digits_end > val.len() {
        return None;
    }
    let digits = core::str::from_utf8(&val[4..digits_end]).ok()?;
    Some(WmsSmscAddress {
        addr_type: String::from(addr_type),
        digits: String::from(digits),
    })
}

/// Encode `QMI_WMS_SET_SMSC_ADDRESS` (`0x0035`) request:
/// `TLV 0x01`: raw ASCII digits (no length prefix).
/// `TLV 0x10`: optional 3-char ASCII type (no length prefix).
pub fn encode_wms_set_smsc_address(txn: u16, addr_type: &str, digits: &str) -> Vec<u8> {
    let type_bytes = addr_type.as_bytes();
    let has_type = type_bytes.len() == 3;
    let cap = 3 + digits.len() + if has_type { 6 } else { 0 };
    let mut b = TlvBuilder::new_request(txn, QMI_WMS_SET_SMSC_ADDRESS, cap);
    b.push_raw(0x01, digits.as_bytes());
    if has_type {
        b.push_raw(0x10, type_bytes);
    }
    b.finish()
}

/// Prepends the mandatory 3GPP SMSC address prefix (`[sc_len, toa, bcd...]` from
/// `TLV 0x15` if structurally valid, otherwise `[0x00]`) to a raw GW TPDU for
/// Android `IRadioMessagingIndication::newSms` / `SmsMessage.createFromPdu`.
fn prepend_gw_smsc_prefix(tpdu: &[u8], smsc_tlv: Option<&[u8]>) -> Vec<u8> {
    if let Some(sc) = smsc_tlv {
        if sc.len() >= 2 && (sc[0] as usize) + 1 == sc.len() && (sc[1] & 0x80) != 0 {
            let mut out = Vec::with_capacity(sc.len() + tpdu.len());
            out.extend_from_slice(sc);
            out.extend_from_slice(tpdu);
            return out;
        }
    }
    let mut out = Vec::with_capacity(1 + tpdu.len());
    out.push(0x00);
    out.extend_from_slice(tpdu);
    out
}

fn decode_wms_transfer_route_tlv(
    tlv: &[u8],
    smsc_tlv: Option<&[u8]>,
    sms_on_ims: bool,
) -> Option<WmsMtMessage> {
    if tlv.len() < 8 {
        return None;
    }
    let ack_indicator = tlv[0];
    let transaction_id = u32::from_le_bytes([tlv[1], tlv[2], tlv[3], tlv[4]]);
    let format = tlv[5];
    let data_len = u16::from_le_bytes([tlv[6], tlv[7]]) as usize;
    let end = 8usize.checked_add(data_len)?;
    if tlv.len() < end {
        return None;
    }
    let tpdu = &tlv[8..end];
    let raw_pdu = if format == WMS_FORMAT_GW_PP {
        prepend_gw_smsc_prefix(tpdu, smsc_tlv)
    } else {
        tpdu.to_vec()
    };
    let hex_pdu = crate::hw_simd::hex_encode_pdu_upper(&raw_pdu);

    Some(WmsMtMessage {
        ack_needed: ack_indicator == 0x00,
        sms_on_ims,
        transaction_id,
        format,
        raw_pdu,
        hex_pdu,
    })
}

/// Decode `QMI_WMS_EVENT_REPORT_IND` (`0x0001`), handling both `TLV 0x11`
/// (`transfer_route_mt_message`) and `TLV 0x10` (`mt_message`, fallback).
/// Prepends `TLV 0x15` (`mt_message_smsc_address`) or `[0x00]` for 3GPP GW TPDUs
/// and extracts `TLV 0x16` (`sms_on_ims`).
pub fn decode_wms_event_report_ind(payload: &[u8]) -> Option<WmsMtMessage> {
    let smsc_tlv = find_tlv(payload, 0x15);
    let sms_on_ims = find_tlv(payload, 0x16)
        .and_then(|v| v.first().copied())
        .unwrap_or(0)
        != 0;
    if let Some(tlv) = find_tlv(payload, 0x11) {
        if let Some(msg) = decode_wms_transfer_route_tlv(tlv, smsc_tlv, sms_on_ims) {
            return Some(msg);
        }
    }
    if let Some(tlv) = find_tlv(payload, 0x10) {
        if let Some(msg) = decode_wms_transfer_route_tlv(tlv, smsc_tlv, sms_on_ims) {
            return Some(msg);
        }
        if tlv.len() >= 5 {
            let storage_type = tlv[0];
            let storage_idx = u32::from_le_bytes([tlv[1], tlv[2], tlv[3], tlv[4]]);
            crate::ffi::log_rild(&format!(
                "WMS_EVENT_REPORT_IND TLV 0x10 (mt_message) storage_type={} idx={}",
                storage_type, storage_idx
            ));
        }
    }
    None
}

/// Decode `QMI_WMS_RAW_SEND_RESP` (`0x0020`) TLVs:
/// - `TLV 0x02`: QMI result/error
/// - `TLV 0x01`: `message_id: u16 LE`
/// - `TLV 0x10`: `cause_code: u16 LE`
/// - `TLV 0x11`: `error_class: u8`
/// - `TLV 0x12`: `gw_cause_info` (`rp_cause: u16 LE`, `tp_cause: u8`, 3 bytes total)
/// - `TLV 0x13`: `error_type: u8` (`0x00` = TEMPORARY for `QMI_ERR 0x0038`)
pub fn decode_wms_raw_send_resp(payload: &[u8]) -> WmsRawSendResp {
    let (qmi_result, qmi_error) = parse_qmi_result(payload).unwrap_or((1, QMI_ERR_MALFORMED_MSG));
    let message_id = find_tlv(payload, 0x01)
        .and_then(|v| (v.len() >= 2).then(|| u16::from_le_bytes([v[0], v[1]])));
    let cause_code = find_tlv(payload, 0x10)
        .and_then(|v| (v.len() >= 2).then(|| u16::from_le_bytes([v[0], v[1]])));
    let error_class = find_tlv(payload, 0x11).and_then(|v| v.first().copied());
    let (rp_cause, tp_cause) = match find_tlv(payload, 0x12) {
        Some(v) if v.len() >= 3 => (Some(u16::from_le_bytes([v[0], v[1]])), Some(v[2])),
        Some(v) if v.len() >= 2 => (Some(u16::from_le_bytes([v[0], v[1]])), None),
        _ => (None, None),
    };
    let error_type = find_tlv(payload, 0x13).and_then(|v| v.first().copied());
    WmsRawSendResp {
        qmi_result,
        qmi_error,
        message_id,
        cause_code,
        error_class,
        rp_cause,
        tp_cause,
        error_type,
    }
}

/// Parse Android SMSC string (`"\"+62811...\",145"` or `"+62811..."`) into `(addr_type, digits)`.
pub fn parse_smsc_input(raw: &str) -> (String, String) {
    let trimmed = raw.trim();
    let (num_part, explicit_type) = match trimmed.split_once(',') {
        Some((n, t)) => (n.trim(), Some(t.trim())),
        None => (trimmed, None),
    };
    let digits = num_part.trim_matches('"').trim();
    let addr_type = match explicit_type {
        Some(t) if !t.is_empty() => t,
        _ if digits.starts_with('+') => "145",
        _ => "129",
    };
    (String::from(addr_type), String::from(digits))
}

// --- QRTR Transport Helpers ---

/// Send a pre-encoded QMI Voice (`0x09`) frame over QRTR if the service is registered.
pub fn send_voice_qmi(qrtr: &mut QrtrSocket, frame: &[u8]) -> Result<u16, i32> {
    let ep = qrtr.registry.lookup(QMI_SVC_VOICE).ok_or(9)?;
    qrtr.send_qmi(ep, frame)
}

/// Send a pre-encoded QMI WMS (`0x05`) frame over QRTR if the service is registered.
pub fn send_wms_qmi(qrtr: &mut QrtrSocket, frame: &[u8]) -> Result<u16, i32> {
    let ep = qrtr.registry.lookup(QMI_SVC_WMS).ok_or(9)?;
    qrtr.send_qmi(ep, frame)
}

/// Register Voice (`0x09`) and WMS (`0x05`) unsolicited indications and MT SMS routes over QRTR.
pub fn register_voice_and_wms_indications(qrtr: &mut QrtrSocket, txn_counter: &mut u16) {
    if let Some(ep) = qrtr.registry.lookup(QMI_SVC_VOICE) {
        let txn = next_txn(txn_counter);
        let req = encode_voice_ind_register(txn, true);
        let _ = qrtr.send_qmi(ep, &req);

        let txn_info = next_txn(txn_counter);
        let req_info = encode_voice_get_all_call_info(txn_info);
        let _ = qrtr.send_qmi(ep, &req_info);
    }
    if let Some(ep) = qrtr.registry.lookup(QMI_SVC_WMS) {
        let t1 = next_txn(txn_counter);
        let r1 = encode_wms_set_routes(t1);
        let _ = qrtr.send_qmi(ep, &r1);

        let t2 = next_txn(txn_counter);
        let r2 = encode_wms_set_event_report(t2, true);
        let _ = qrtr.send_qmi(ep, &r2);

        let t3 = next_txn(txn_counter);
        let r3 = encode_wms_ind_register(t3, true);
        let _ = qrtr.send_qmi(ep, &r3);
    }
}

/// Dial a voice or emergency call in `VoiceSmsEngine` and transmit `QMI_VOICE_DIAL_CALL`.
pub fn dial_over_qrtr(
    engine: &mut VoiceSmsEngine,
    qrtr: &mut QrtrSocket,
    txn_counter: &mut u16,
    slot: usize,
    number: &str,
) -> Option<i32> {
    let idx = engine.dial(slot, number)?;
    let emergency = engine
        .get_call(slot, idx)
        .map_or_else(|| is_standard_emergency_number(number), |c| c.is_emergency);
    let txn = next_txn(txn_counter);
    let frame = encode_voice_dial_call(txn, number.trim(), emergency);
    let _ = send_voice_qmi(qrtr, &frame);
    Some(idx)
}

/// Hang up a call in `VoiceSmsEngine` and transmit `QMI_VOICE_END_CALL`.
pub fn hangup_over_qrtr(
    engine: &mut VoiceSmsEngine,
    qrtr: &mut QrtrSocket,
    txn_counter: &mut u16,
    slot: usize,
    call_index: i32,
) -> bool {
    let qmi_call_id = engine
        .get_call(slot, call_index)
        .map_or(call_index as u8, |c| c.qmi_call_id);
    if !engine.hangup(slot, call_index) {
        return false;
    }
    let txn = next_txn(txn_counter);
    let frame = encode_voice_end_call(txn, qmi_call_id);
    let _ = send_voice_qmi(qrtr, &frame);
    true
}

/// Answer an incoming/waiting call in `VoiceSmsEngine` and transmit `QMI_VOICE_ANSWER_CALL`.
pub fn answer_over_qrtr(
    engine: &mut VoiceSmsEngine,
    qrtr: &mut QrtrSocket,
    txn_counter: &mut u16,
    slot: usize,
    call_index: i32,
) -> bool {
    if !engine.answer(slot, call_index) {
        return false;
    }
    let qmi_call_id = engine
        .get_call(slot, call_index)
        .map_or(call_index as u8, |c| c.qmi_call_id);
    let txn = next_txn(txn_counter);
    let frame = encode_voice_answer_call(txn, qmi_call_id, false);
    let _ = send_voice_qmi(qrtr, &frame);
    true
}

/// Reject an incoming/waiting call in `VoiceSmsEngine` and transmit `QMI_VOICE_END_CALL` (`0x0021`)
/// with `TLV 0x01 = call_id`.
pub fn reject_over_qrtr(
    engine: &mut VoiceSmsEngine,
    qrtr: &mut QrtrSocket,
    txn_counter: &mut u16,
    slot: usize,
    call_index: i32,
) -> bool {
    let qmi_call_id = engine
        .get_call(slot, call_index)
        .map_or(call_index as u8, |c| c.qmi_call_id);
    if !engine.reject(slot, call_index) {
        return false;
    }
    let txn = next_txn(txn_counter);
    let frame = encode_voice_end_call(txn, qmi_call_id);
    let _ = send_voice_qmi(qrtr, &frame);
    true
}

/// Originate a USSD request (`QMI_VOICE_ORIG_USSD`, `0x003A`) over QRTR.
pub fn send_ussd_over_qrtr(
    qrtr: &mut QrtrSocket,
    txn_counter: &mut u16,
    ussd: &str,
    answer_active: bool,
) -> bool {
    if ussd.is_empty() {
        return false;
    }
    let txn = next_txn(txn_counter);
    let frame = if answer_active {
        encode_voice_answer_ussd(txn, ussd)
    } else {
        encode_voice_orig_ussd(txn, ussd)
    };
    let res = send_voice_qmi(qrtr, &frame);
    crate::ffi::log_rild(&format!(
        "VOICE send_ussd answer={} len={} qrtr_res={:?}",
        answer_active,
        ussd.len(),
        res
    ));
    res.is_ok() || qrtr.fd() < 0
}

/// Cancel a pending USSD session (`QMI_VOICE_CANCEL_USSD`, `0x003C`) over QRTR.
pub fn cancel_ussd_over_qrtr(qrtr: &mut QrtrSocket, txn_counter: &mut u16) -> bool {
    let txn = next_txn(txn_counter);
    let frame = encode_voice_cancel_ussd(txn);
    let _ = send_voice_qmi(qrtr, &frame);
    true
}

/// Start or stop continuous DTMF (`0x0029` / `0x002A`) over QRTR for `call_index`.
pub fn dtmf_over_qrtr(
    engine: &VoiceSmsEngine,
    qrtr: &mut QrtrSocket,
    txn_counter: &mut u16,
    slot: usize,
    call_index: i32,
    digit: u8,
    start: bool,
) -> bool {
    let qmi_call_id = match engine.get_call(slot, call_index) {
        Some(c) => c.qmi_call_id,
        None => return false,
    };
    let txn = next_txn(txn_counter);
    let frame = if start {
        encode_voice_start_cont_dtmf(txn, qmi_call_id, digit)
    } else {
        encode_voice_stop_cont_dtmf(txn, qmi_call_id)
    };
    let _ = send_voice_qmi(qrtr, &frame);
    true
}

/// Execute `QMI_VOICE_MANAGE_CALLS` (`0x0031`) in `VoiceSmsEngine` and over QRTR.
pub fn manage_calls_over_qrtr(
    engine: &mut VoiceSmsEngine,
    qrtr: &mut QrtrSocket,
    txn_counter: &mut u16,
    slot: usize,
    sups_type: u8,
    call_index: Option<i32>,
) -> bool {
    let qmi_call_id = call_index.and_then(|idx| engine.get_call(slot, idx).map(|c| c.qmi_call_id));
    if !engine.manage_calls(slot, sups_type, call_index) {
        return false;
    }
    let txn = next_txn(txn_counter);
    let frame = encode_voice_manage_calls(txn, sups_type, qmi_call_id);
    let _ = send_voice_qmi(qrtr, &frame);
    true
}

fn discover_wms_service(sock: &mut QrtrSocket) -> Option<QrtrEndpoint> {
    if let Some(ep) = sock.registry.lookup(QMI_SVC_WMS) {
        return Some(ep);
    }
    sock.send_lookup(QMI_SVC_WMS, 0).ok()?;
    let mut buf = [0u8; WMS_QRTR_RX_BUF_SIZE];
    for _ in 0..8 {
        if sock
            .recv_with_timeout(&mut buf, WMS_LOOKUP_TIMEOUT_MS)
            .is_err()
        {
            break;
        }
        if let Some(ep) = sock.registry.lookup(QMI_SVC_WMS) {
            return Some(ep);
        }
    }
    sock.registry.lookup(QMI_SVC_WMS)
}

fn send_wms_and_wait(
    sock: &mut QrtrSocket,
    ep: QrtrEndpoint,
    req: &[u8],
    expected_msg_id: u16,
    expected_txn: u16,
    timeout_ms: i32,
) -> Result<Vec<u8>, i32> {
    sock.send_qmi(ep, req)?;
    let mut buf = [0u8; WMS_QRTR_RX_BUF_SIZE];
    for _ in 0..32 {
        let (len, src) = sock.recv_with_timeout(&mut buf, timeout_ms)?;
        if src.sq_port == QRTR_PORT_CTRL {
            continue;
        }
        if let Some((hdr, payload)) = qmi_codecs::decode_frame(&buf[..len]) {
            if hdr.ctrl_flags == QMI_CTRL_RESP
                && hdr.msg_id == expected_msg_id
                && hdr.txn_id == expected_txn
            {
                return Ok(payload.to_vec());
            }
        }
    }
    Err(110) // ETIMEDOUT
}

#[inline]
fn sleep_ms(ms: u32) {
    #[repr(C)]
    struct Timespec {
        tv_sec: isize,
        tv_nsec: isize,
    }
    extern "C" {
        fn nanosleep(req: *const Timespec, rem: *mut Timespec) -> i32;
    }
    let ts = Timespec {
        tv_sec: (ms / 1000) as isize,
        tv_nsec: ((ms % 1000) as isize) * 1_000_000,
    };
    unsafe {
        let _ = nanosleep(&ts, core::ptr::null_mut());
    }
}

/// Bind a QRTR WMS socket to `slot` (`0 = PRIMARY`, `1 = SECONDARY`) via
/// `QMI_WMS_BIND_SUBSCRIPTION` (`0x004C`), retrying up to 10 times with 500ms timeout
/// and 500ms backoff on transient errors. Never swallows bind errors or timeouts.
pub fn bind_wms_subscription(
    sock: &mut QrtrSocket,
    ep: QrtrEndpoint,
    slot: usize,
    txn_counter: &mut u16,
) -> Result<(), i32> {
    if slot >= MAX_SLOTS {
        return Err(22); // EINVAL
    }
    let mut last_err = 5; // EIO
    for attempt in 0..WMS_BIND_MAX_RETRIES {
        let txn_bind = next_txn(txn_counter);
        let req_bind = encode_wms_bind_subscription(txn_bind, slot as u8);
        match send_wms_and_wait(
            sock,
            ep,
            &req_bind,
            QMI_WMS_BIND_SUBSCRIPTION,
            txn_bind,
            WMS_BIND_TIMEOUT_MS,
        ) {
            Ok(resp_bind) => match parse_qmi_result(&resp_bind) {
                Some((res, err)) if res == QMI_RESULT_SUCCESS || err == 0x001A => {
                    return Ok(());
                }
                Some((res, err)) => {
                    crate::ffi::log_rild(&format!(
                        "WMS_BIND_SUBSCRIPTION (0x004C) failed slot={} attempt={}/{} res={} err=0x{:04X}",
                        slot,
                        attempt + 1,
                        WMS_BIND_MAX_RETRIES,
                        res,
                        err
                    ));
                    last_err = 5;
                }
                None => {
                    crate::ffi::log_rild(&format!(
                        "WMS_BIND_SUBSCRIPTION (0x004C) malformed response slot={} attempt={}/{}",
                        slot,
                        attempt + 1,
                        WMS_BIND_MAX_RETRIES
                    ));
                    last_err = 74; // EBADMSG
                }
            },
            Err(errno) => {
                crate::ffi::log_rild(&format!(
                    "WMS_BIND_SUBSCRIPTION (0x004C) transport error slot={} attempt={}/{} errno={}",
                    slot,
                    attempt + 1,
                    WMS_BIND_MAX_RETRIES,
                    errno
                ));
                last_err = errno;
            }
        }
        if attempt + 1 < WMS_BIND_MAX_RETRIES {
            sleep_ms(WMS_BIND_BACKOFF_MS);
        }
    }
    Err(last_err)
}

/// Complete per-slot WMS initialization sequence over QRTR:
/// 1. `QMI_WMS_BIND_SUBSCRIPTION` (`0x004C`) with retry (never swallowed)
/// 2. `QMI_WMS_SET_ROUTES` (`0x0032`)
/// 3. `QMI_WMS_SET_EVENT_REPORT` (`0x0001`)
/// 4. `QMI_WMS_INDICATION_REGISTER` (`0x0047`)
pub fn init_wms_for_slot(
    qrtr: &mut QrtrSocket,
    slot: usize,
    txn_counter: &mut u16,
) -> Result<(), i32> {
    let ep = discover_wms_service(qrtr).ok_or(19)?; // ENODEV
    bind_wms_subscription(qrtr, ep, slot, txn_counter)?;

    let t1 = next_txn(txn_counter);
    let r1 = encode_wms_set_routes(t1);
    let _ = send_wms_and_wait(qrtr, ep, &r1, QMI_WMS_SET_ROUTES, t1, WMS_WAIT_TIMEOUT_MS)?;

    let t2 = next_txn(txn_counter);
    let r2 = encode_wms_set_event_report(t2, true);
    let _ = send_wms_and_wait(qrtr, ep, &r2, QMI_WMS_SET_EVENT_REPORT, t2, WMS_WAIT_TIMEOUT_MS)?;

    let t3 = next_txn(txn_counter);
    let r3 = encode_wms_ind_register(t3, true);
    let _ = send_wms_and_wait(qrtr, ep, &r3, QMI_WMS_IND_REGISTER, t3, WMS_WAIT_TIMEOUT_MS)?;

    Ok(())
}

fn open_bound_wms_socket(slot: usize, txn_counter: &mut u16) -> Result<(QrtrSocket, QrtrEndpoint), i32> {
    let mut sock = QrtrSocket::open()?;
    let ep = discover_wms_service(&mut sock).ok_or(19)?; // ENODEV
    bind_wms_subscription(&mut sock, ep, slot, txn_counter)?;
    Ok((sock, ep))
}

fn map_wms_send_resp(slot: usize, fallback_ref: i32, resp: WmsRawSendResp) -> SmsSendOutcome {
    crate::ffi::log_rild(&format!(
        "WMS_RAW_SEND_RESP slot={} res={} err=0x{:04X} msg_id={:?} cause={:?} err_class={:?} rp_cause={:?} tp_cause={:?} err_type={:?}",
        slot,
        resp.qmi_result,
        resp.qmi_error,
        resp.message_id,
        resp.cause_code,
        resp.error_class,
        resp.rp_cause,
        resp.tp_cause,
        resp.error_type,
    ));
    if resp.qmi_result == QMI_RESULT_SUCCESS {
        let msg_ref = resp.message_id.map(i32::from).unwrap_or(fallback_ref);
        return SmsSendOutcome {
            message_ref: msg_ref,
            radio_error: RADIO_ERROR_NONE,
            error_code: -1,
        };
    }

    // Exact qcril_mo_sms_cb rules on failure (result == 1):
    // error_code is ONLY populated on QMI_ERR_CAUSE_CODE (0x0036), preferring
    // TLV 0x12.rp_cause else TLV 0x10.cause_code; never leak raw QMI errors.
    let error_code = if resp.qmi_error == 0x0036 {
        resp.rp_cause
            .map(i32::from)
            .or_else(|| resp.cause_code.map(i32::from))
            .unwrap_or(-1)
    } else {
        -1
    };

    if resp.qmi_error == 0x0036 && resp.tp_cause == Some(0xC5) {
        let msg_ref = resp.message_id.map(i32::from).unwrap_or(fallback_ref);
        return SmsSendOutcome {
            message_ref: msg_ref,
            radio_error: RADIO_ERROR_NONE,
            error_code,
        };
    }

    if resp.qmi_error == 0x0062 {
        return SmsSendOutcome {
            message_ref: 0,
            radio_error: RADIO_ERROR_FDN_CHECK_FAILURE,
            error_code,
        };
    }

    if matches!(resp.qmi_error, 0x0002 | 0x0034 | 0x0035 | 0x0046) {
        return SmsSendOutcome {
            message_ref: if resp.qmi_error == 0x0046 { -1 } else { 0 },
            radio_error: RADIO_ERROR_SMS_SEND_FAIL_RETRY,
            error_code,
        };
    }

    if resp.qmi_error == 0x0038 && resp.error_type == Some(0x00) {
        return SmsSendOutcome {
            message_ref: 0,
            radio_error: RADIO_ERROR_SMS_SEND_FAIL_RETRY,
            error_code,
        };
    }

    if resp.qmi_error == 0x0036
        && (matches!(resp.rp_cause, Some(38 | 41 | 42 | 69)) || resp.error_class == Some(0x00))
    {
        return SmsSendOutcome {
            message_ref: 0,
            radio_error: RADIO_ERROR_SMS_SEND_FAIL_RETRY,
            error_code,
        };
    }

    SmsSendOutcome {
        message_ref: 0,
        radio_error: RADIO_ERROR_GENERIC_FAILURE,
        error_code,
    }
}

/// Blocking outbound 3GPP SMS send over a dedicated slot-bound QRTR WMS socket
/// (runs lock-free outside `RUNTIME`), waiting up to 60s (3GPP TR1M) for
/// `QMI_WMS_RAW_SEND_RESP` (`0x0020`).
pub fn send_sms_blocking_ex(
    slot: usize,
    smsc_pdu: &str,
    pdu: &str,
    fallback_ref: i32,
    opts: WmsRawSendOptions,
) -> SmsSendOutcome {
    let mut txn_c = 1u16;
    let txn = next_txn(&mut txn_c);
    let Some(frame) = encode_wms_raw_send_hex_ex(txn, smsc_pdu, pdu, opts) else {
        return SmsSendOutcome {
            message_ref: 0,
            radio_error: RADIO_ERROR_INVALID_ARGUMENTS,
            error_code: -1,
        };
    };

    let Ok(mut sock) = QrtrSocket::open() else {
        crate::ffi::log_rild(&format!(
            "WMS_RAW_SEND slot={}: failed to open QRTR socket",
            slot
        ));
        return SmsSendOutcome {
            message_ref: 0,
            radio_error: RADIO_ERROR_GENERIC_FAILURE,
            error_code: -1,
        };
    };
    let Some(ep) = discover_wms_service(&mut sock) else {
        crate::ffi::log_rild(&format!(
            "WMS_RAW_SEND slot={}: QMI_SVC_WMS not discovered",
            slot
        ));
        return SmsSendOutcome {
            message_ref: 0,
            radio_error: RADIO_ERROR_GENERIC_FAILURE,
            error_code: -1,
        };
    };
    if let Err(errno) = bind_wms_subscription(&mut sock, ep, slot, &mut txn_c) {
        crate::ffi::log_rild(&format!(
            "WMS_RAW_SEND slot={}: WMS_BIND_SUBSCRIPTION (0x004C) failed after retries errno={}",
            slot, errno
        ));
        return SmsSendOutcome {
            message_ref: 0,
            radio_error: RADIO_ERROR_SMS_SEND_FAIL_RETRY,
            error_code: -1,
        };
    }

    match send_wms_and_wait(
        &mut sock,
        ep,
        &frame,
        QMI_WMS_RAW_SEND,
        txn,
        WMS_RAW_SEND_TIMEOUT_MS,
    ) {
        Ok(payload) => {
            let decoded = decode_wms_raw_send_resp(&payload);
            map_wms_send_resp(slot, fallback_ref, decoded)
        }
        Err(errno) => {
            crate::ffi::log_rild(&format!(
                "WMS_RAW_SEND slot={} timed out / failed errno={}",
                slot, errno
            ));
            SmsSendOutcome {
                message_ref: 0,
                radio_error: RADIO_ERROR_SMS_SEND_FAIL_RETRY,
                error_code: -1,
            }
        }
    }
}

/// Blocking normal CS outbound 3GPP SMS send (`sendSms`).
pub fn send_sms_blocking(
    slot: usize,
    smsc_pdu: &str,
    pdu: &str,
    fallback_ref: i32,
) -> SmsSendOutcome {
    send_sms_blocking_ex(slot, smsc_pdu, pdu, fallback_ref, WmsRawSendOptions::default())
}

/// Blocking CS outbound 3GPP SMS send with `expectMore` (`sendSmsExpectMore`).
pub fn send_sms_expect_more_blocking(
    slot: usize,
    smsc_pdu: &str,
    pdu: &str,
    fallback_ref: i32,
) -> SmsSendOutcome {
    send_sms_blocking_ex(
        slot,
        smsc_pdu,
        pdu,
        fallback_ref,
        WmsRawSendOptions {
            sms_on_ims: false,
            expect_more: true,
            retry: false,
            message_ref: 0,
        },
    )
}

/// Blocking IMS outbound 3GPP SMS send (`sendImsSms`).
pub fn send_ims_sms_blocking(
    slot: usize,
    smsc_pdu: &str,
    pdu: &str,
    fallback_ref: i32,
    retry: bool,
    message_ref: u32,
) -> SmsSendOutcome {
    send_sms_blocking_ex(
        slot,
        smsc_pdu,
        pdu,
        fallback_ref,
        WmsRawSendOptions {
            sms_on_ims: true,
            expect_more: false,
            retry,
            message_ref,
        },
    )
}

/// Send an outbound 3GPP SMS via `QMI_WMS_RAW_SEND` (`0x0020`, format `GW_PP = 6`) over QRTR,
/// waiting synchronously for `QMI_WMS_RAW_SEND_RESP` (`0x0020`, 60s timeout) when live.
pub fn send_sms_over_qrtr(
    engine: &mut VoiceSmsEngine,
    qrtr: &mut QrtrSocket,
    txn_counter: &mut u16,
    slot: usize,
    smsc_pdu: &str,
    pdu: &str,
) -> Option<i32> {
    let msg_ref = engine.send_sms(slot, smsc_pdu, pdu)?;
    let txn = next_txn(txn_counter);
    let frame = encode_wms_raw_send_hex(txn, smsc_pdu, pdu)?;
    if let Some(ep) = qrtr.registry.lookup(QMI_SVC_WMS) {
        if qrtr.fd() >= 0 {
            match send_wms_and_wait(qrtr, ep, &frame, QMI_WMS_RAW_SEND, txn, WMS_RAW_SEND_TIMEOUT_MS) {
                Ok(payload) => {
                    let outcome = map_wms_send_resp(slot, msg_ref, decode_wms_raw_send_resp(&payload));
                    return if outcome.radio_error == RADIO_ERROR_NONE {
                        Some(outcome.message_ref)
                    } else {
                        None
                    };
                }
                Err(errno) => {
                    crate::ffi::log_rild(&format!(
                        "send_sms_over_qrtr slot={} wait failed errno={}",
                        slot, errno
                    ));
                    return None;
                }
            }
        }
    }
    Some(msg_ref)
}

/// Query SMSC address via `QMI_WMS_GET_SMSC_ADDRESS` (`0x0034`) over a slot-bound QRTR socket.
pub fn get_smsc_address(slot: usize) -> Result<String, i32> {
    if slot >= MAX_SLOTS {
        return Err(22);
    }
    let mut txn_c = 1u16;
    let (mut sock, ep) = open_bound_wms_socket(slot, &mut txn_c)?;
    let txn = next_txn(&mut txn_c);
    let req = encode_wms_get_smsc_address(txn);
    let payload = send_wms_and_wait(
        &mut sock,
        ep,
        &req,
        QMI_WMS_GET_SMSC_ADDRESS,
        txn,
        WMS_WAIT_TIMEOUT_MS,
    )?;
    if let Some((res, err)) = parse_qmi_result(&payload) {
        if res != QMI_RESULT_SUCCESS {
            crate::ffi::log_rild(&format!(
                "WMS_GET_SMSC_ADDRESS (0x0034) slot={} failed res={} err=0x{:04X}",
                slot, res, err
            ));
            return Err(5);
        }
    }
    let addr = decode_wms_get_smsc_address(&payload).ok_or(74)?;
    crate::ffi::log_rild(&format!(
        "WMS_GET_SMSC_ADDRESS (0x0034) slot={} type='{}' digits='{}'",
        slot, addr.addr_type, addr.digits
    ));
    Ok(addr.digits)
}

/// Update SMSC address via `QMI_WMS_SET_SMSC_ADDRESS` (`0x0035`) over a slot-bound QRTR socket.
pub fn set_smsc_address(slot: usize, smsc: &str) -> Result<(), i32> {
    if slot >= MAX_SLOTS {
        return Err(22);
    }
    let (addr_type, digits) = parse_smsc_input(smsc);
    if digits.is_empty() {
        return Err(22);
    }
    let mut txn_c = 1u16;
    let (mut sock, ep) = open_bound_wms_socket(slot, &mut txn_c)?;
    let txn = next_txn(&mut txn_c);
    let req = encode_wms_set_smsc_address(txn, &addr_type, &digits);
    let payload = send_wms_and_wait(
        &mut sock,
        ep,
        &req,
        QMI_WMS_SET_SMSC_ADDRESS,
        txn,
        WMS_WAIT_TIMEOUT_MS,
    )?;
    if let Some((res, err)) = parse_qmi_result(&payload) {
        crate::ffi::log_rild(&format!(
            "WMS_SET_SMSC_ADDRESS (0x0035) slot={} type='{}' digits='{}' res={} err=0x{:04X}",
            slot, addr_type, digits, res, err
        ));
        if res != QMI_RESULT_SUCCESS {
            return Err(5);
        }
    }
    Ok(())
}

/// Send `QMI_WMS_SEND_ACK` (`0x0037`) over QRTR for the last received MT SMS on `slot`
/// with explicit `sms_on_ims` flag.
pub fn send_sms_ack_over_qrtr_ex(
    engine: &mut VoiceSmsEngine,
    qrtr: &mut QrtrSocket,
    txn_counter: &mut u16,
    slot: usize,
    success: bool,
    fail_cause: Option<u16>,
    sms_on_ims: bool,
) -> bool {
    let Some(mt_txn_id) = engine.pop_mt_sms_txn(slot) else {
        return false;
    };
    let txn = next_txn(txn_counter);
    let frame = encode_wms_send_ack_ex(txn, mt_txn_id, success, fail_cause, sms_on_ims);
    let _ = send_wms_qmi(qrtr, &frame);
    true
}

/// Send `QMI_WMS_SEND_ACK` (`0x0037`) over QRTR for the last received MT SMS on `slot`,
/// preserving `sms_on_ims` (`TLV 0x12`) and skipping `0x0037` when `ack_needed == false`.
pub fn send_sms_ack_over_qrtr(
    engine: &mut VoiceSmsEngine,
    qrtr: &mut QrtrSocket,
    txn_counter: &mut u16,
    slot: usize,
    success: bool,
    fail_cause: Option<u16>,
) -> bool {
    let Some(entry) = engine.pop_mt_sms_txn_ex(slot) else {
        return false;
    };
    if !entry.ack_needed {
        return true;
    }
    let txn = next_txn(txn_counter);
    let frame = encode_wms_send_ack_ex(
        txn,
        entry.transaction_id,
        success,
        fail_cause,
        entry.sms_on_ims,
    );
    let _ = send_wms_qmi(qrtr, &frame);
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn emergency_number_safety_guarantee() {
        let required = ["112", "911", "110", "118", "119", "113", "000", "08", "999"];
        for num in required {
            assert!(
                is_standard_emergency_number(num),
                "Emergency number {num} must be recognized"
            );
        }
        // Whitespace-padded emergency numbers should still be recognized.
        assert!(is_standard_emergency_number(" 112 "));
        assert!(is_standard_emergency_number("\t911\n"));

        // Non-emergency numbers must not match.
        let non_emergency = ["", " ", "1120", "0112", "9111", "+628123456789", "147", "123"];
        for num in non_emergency {
            assert!(
                !is_standard_emergency_number(num),
                "Non-emergency number {num} must not match"
            );
        }

        // Verify dial flags emergency calls accurately.
        let mut engine = VoiceSmsEngine::new();
        let emg_idx = engine.dial(0, "112").expect("dial 112");
        let emg_call = engine.get_call(0, emg_idx).expect("call exists");
        assert!(emg_call.is_emergency);
        assert!(!emg_call.is_mt);

        let reg_idx = engine.dial(0, "+628111222333").expect("dial regular");
        let reg_call = engine.get_call(0, reg_idx).expect("call exists");
        assert!(!reg_call.is_emergency);
    }

    #[test]
    fn seven_call_limit_per_slot() {
        let mut engine = VoiceSmsEngine::new();

        for i in 1..=MAX_CALLS_PER_SLOT {
            let idx = engine.dial(0, "+628100000000");
            assert_eq!(idx, Some(i as i32));
        }
        assert_eq!(engine.active_calls(0), MAX_CALLS_PER_SLOT);

        // 8th call on slot 0 must be rejected.
        assert_eq!(engine.dial(0, "+628100000001"), None);
        assert_eq!(engine.incoming_call(0, "+628100000002", 8), None);
        assert_eq!(engine.active_calls(0), MAX_CALLS_PER_SLOT);

        // Slot 1 is independent and still accepts calls.
        assert_eq!(engine.dial(1, "119"), Some(1));
        assert_eq!(engine.active_calls(1), 1);

        // Hanging up one call on slot 0 frees its index for reuse.
        assert!(engine.hangup(0, 3));
        assert_eq!(engine.active_calls(0), MAX_CALLS_PER_SLOT - 1);
        assert_eq!(engine.dial(0, "110"), Some(3));
        assert_eq!(engine.active_calls(0), MAX_CALLS_PER_SLOT);
    }

    #[test]
    fn dial_answer_hangup_and_mute_lifecycle() {
        let mut engine = VoiceSmsEngine::new();

        // Mute state defaults to false and is tracked per slot.
        assert!(!engine.get_mute(0));
        assert!(!engine.get_mute(1));
        engine.set_mute(0, true);
        assert!(engine.get_mute(0));
        assert!(!engine.get_mute(1));

        // Out-of-bounds slot checks.
        assert_eq!(engine.dial(99, "112"), None);
        assert!(!engine.answer(99, 1));
        assert!(!engine.hangup(99, 1));
        assert_eq!(engine.active_calls(99), 0);
        assert!(!engine.get_mute(99));

        // Empty number rejected.
        assert_eq!(engine.dial(0, "   "), None);

        // MO dial -> answer -> hold on second call -> hangup lifecycle.
        let c1 = engine.dial(0, "+628123456789").expect("dial c1");
        assert_eq!(engine.active_calls(0), 1);
        assert_eq!(
            engine.get_call(0, c1).unwrap().state,
            VoiceCallState::Dialing
        );

        assert!(engine.answer(0, c1));
        assert_eq!(
            engine.get_call(0, c1).unwrap().state,
            VoiceCallState::Active
        );

        // Incoming second call arrives as Waiting, answering puts c1 on Holding.
        let c2 = engine
            .incoming_call(0, "+628987654321", 42)
            .expect("incoming c2");
        assert_eq!(engine.active_calls(0), 2);
        assert_eq!(
            engine.get_call(0, c2).unwrap().state,
            VoiceCallState::Waiting
        );
        assert_eq!(engine.get_call(0, c2).unwrap().qmi_call_id, 42);

        assert!(engine.answer(0, c2));
        assert_eq!(
            engine.get_call(0, c2).unwrap().state,
            VoiceCallState::Active
        );
        assert_eq!(
            engine.get_call(0, c1).unwrap().state,
            VoiceCallState::Holding
        );

        // Hangup both calls.
        assert!(engine.hangup(0, c1));
        assert!(!engine.hangup(0, c1)); // already hung up
        assert_eq!(engine.active_calls(0), 1);

        assert!(engine.hangup(0, c2));
        assert_eq!(engine.active_calls(0), 0);
        assert!(!engine.answer(0, c2));
    }

    #[test]
    fn sms_hex_pdu_roundtrip_and_send() {
        let sample = vec![0x00, 0x11, 0x00, 0x0B, 0x91, 0x62, 0x81, 0xAF, 0xFF];
        let encoded = hex_encode_pdu(&sample);
        assert_eq!(encoded, "0011000B916281AFFF");
        assert_eq!(hex_decode_pdu(&encoded), Some(sample));

        // Lowercase and mixed-case decoding work.
        assert_eq!(hex_decode_pdu("0a1Bff"), Some(vec![0x0A, 0x1B, 0xFF]));
        assert_eq!(hex_decode_pdu(""), Some(Vec::new()));

        // Invalid hex rejected.
        assert_eq!(hex_decode_pdu("0"), None);
        assert_eq!(hex_decode_pdu("ABC"), None);
        assert_eq!(hex_decode_pdu("0G"), None);
        assert_eq!(hex_decode_pdu("ZZ"), None);

        // send_sms validates PDUs and returns monotonic message_ref per slot.
        let mut engine = VoiceSmsEngine::new();
        assert_eq!(engine.send_sms(0, "", ""), None);
        assert_eq!(engine.send_sms(0, "ZZ", "0011"), None);
        assert_eq!(engine.send_sms(0, "", "001"), None);
        assert_eq!(engine.send_sms(99, "", "0011"), None);

        let r1 = engine.send_sms(0, "", "0011000B916281AFFF").expect("sms 1");
        let r2 = engine
            .send_sms(0, "079126180000F0", "01000B916281")
            .expect("sms 2");
        assert!(r2 > r1);
        assert_eq!(r1, 1);
        assert_eq!(r2, 2);

        let records = engine.sms_records(0);
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].message_ref, 1);
        assert_eq!(records[0].smsc_pdu, "");
        assert_eq!(records[0].pdu, "0011000B916281AFFF");
        assert_eq!(records[0].retry_count, 0);
        assert_eq!(records[1].message_ref, 2);
        assert_eq!(records[1].smsc_pdu, "079126180000F0");
    }

    #[test]
    fn qmi_voice_codecs_and_call_state_sync() {
        // 0x0003 IND_REGISTER
        let reg = encode_voice_ind_register(1, true);
        let (h, p) = crate::qmi_codecs::decode_frame(&reg).unwrap();
        assert_eq!(h.msg_id, QMI_VOICE_IND_REGISTER);
        assert_eq!(find_tlv(p, 0x13), Some(&[1][..]));

        // 0x0020 DIAL_CALL emergency (0x10=9, 0x14=1)
        let emg = encode_voice_dial_call(2, "112", true);
        let (h, p) = crate::qmi_codecs::decode_frame(&emg).unwrap();
        assert_eq!(h.msg_id, QMI_VOICE_DIAL_CALL);
        assert_eq!(find_tlv(p, 0x01), Some(b"112".as_slice()));
        assert_eq!(find_tlv(p, 0x10), Some(&[9][..]));
        assert_eq!(find_tlv(p, 0x14), Some(&[1][..]));

        // 0x0021 END_CALL for rejectCall (TLV 0x01 = call_id)
        let rej = crate::qmi_codecs::encode_voice_reject_call(3, 4);
        let (h, p) = crate::qmi_codecs::decode_frame(&rej).unwrap();
        assert_eq!(h.msg_id, QMI_VOICE_END_CALL);
        assert_eq!(find_tlv(p, 0x01), Some(&[4][..]));
        assert_eq!(find_tlv(p, 0x15), None);

        // map_qmi_call_state (Qualcomm call_state_enum_v02)
        assert_eq!(map_qmi_call_state(0x01), (Some(VoiceCallState::Dialing), false));
        assert_eq!(map_qmi_call_state(0x02), (Some(VoiceCallState::Incoming), false));
        assert_eq!(map_qmi_call_state(0x03), (Some(VoiceCallState::Active), false));
        assert_eq!(map_qmi_call_state(0x04), (Some(VoiceCallState::Dialing), false));
        assert_eq!(map_qmi_call_state(0x05), (Some(VoiceCallState::Alerting), false));
        assert_eq!(map_qmi_call_state(0x06), (Some(VoiceCallState::Holding), false));
        assert_eq!(map_qmi_call_state(0x07), (Some(VoiceCallState::Waiting), false));
        assert_eq!(map_qmi_call_state(0x08), (None, true));
        assert_eq!(map_qmi_call_state(0x09), (None, true));
        assert_eq!(map_qmi_call_state(0x0A), (Some(VoiceCallState::Incoming), false));

        // 0x0029/0x002A START/STOP_CONT_DTMF & 0x0031 MANAGE_CALLS
        let start_dtmf = encode_voice_start_cont_dtmf(4, 2, b'5');
        let (h, p) = crate::qmi_codecs::decode_frame(&start_dtmf).unwrap();
        assert_eq!(h.msg_id, QMI_VOICE_START_CONT_DTMF);
        assert_eq!(find_tlv(p, 0x01), Some(&[2, b'5'][..]));

        let stop_dtmf = encode_voice_stop_cont_dtmf(5, 2);
        let (h, p) = crate::qmi_codecs::decode_frame(&stop_dtmf).unwrap();
        assert_eq!(h.msg_id, QMI_VOICE_STOP_CONT_DTMF);
        assert_eq!(find_tlv(p, 0x01), Some(&[2][..]));

        let mg = encode_voice_manage_calls(6, VOICE_SUPS_SEPARATE_CONN, Some(2));
        let (h, p) = crate::qmi_codecs::decode_frame(&mg).unwrap();
        assert_eq!(h.msg_id, QMI_VOICE_MANAGE_CALLS);
        assert_eq!(find_tlv(p, 0x01), Some(&[VOICE_SUPS_SEPARATE_CONN][..]));
        assert_eq!(find_tlv(p, 0x10), Some(&[2][..]));

        // 0x002E ALL_CALL_STATUS_IND decode & engine sync
        let mut b = TlvBuilder::new(QMI_CTRL_IND, 0, QMI_VOICE_ALL_CALL_STATUS_IND);
        // 1 call: call_id=7, state=0x02 (Incoming), type=0x00, dir=0x02 (MT), mode=0x04 (LTE), mpty=0, als=0
        b.push_raw(0x01, &[1, 7, 0x02, 0x00, 0x02, 0x04, 0x00, 0x00]);
        // remote_party_number: count=1, call_id=7, pi=0, len=4, "+628"
        b.push_raw(0x10, &[1, 7, 0, 4, b'+', b'6', b'2', b'8']);
        let ind_frame = b.finish();
        let (ih, ip) = crate::qmi_codecs::decode_frame(&ind_frame).unwrap();

        let mut engine = VoiceSmsEngine::new();
        let mut inds = IndicationQueue::new();
        assert!(engine.handle_voice_qmi_frame(0, ih.msg_id, ih.ctrl_flags, ip, &mut inds));
        assert_eq!(engine.active_calls(0), 1);
        assert_eq!(engine.calls(0)[0].qmi_call_id, 7);
        assert_eq!(engine.calls(0)[0].state, VoiceCallState::Incoming);
        assert_eq!(engine.calls(0)[0].number, "+628");
        assert!(engine.calls(0)[0].is_mt);
        assert_eq!(inds.pop().unwrap().kind, IndicationKind::CallStateChanged as i32);

        // 0x003E USSD_IND dispatch & queue pop (QMI v02: 2 = ACTION_REQUIRED -> Android 1 REQUEST)
        let mut ub = TlvBuilder::new(QMI_CTRL_IND, 0, QMI_VOICE_USSD_IND);
        ub.push_u8(0x01, 2); // QMI ACTION_REQUIRED -> Android REQUEST (1)
        ub.push_raw(0x10, &[0x01, 10, b'S', b'a', b'l', b'd', b'o', b' ', b'1', b'0', b'0', b'0']);
        let u_frame = ub.finish();
        let (uh, up) = crate::qmi_codecs::decode_frame(&u_frame).unwrap();
        assert!(engine.handle_voice_qmi_frame(0, uh.msg_id, uh.ctrl_flags, up, &mut inds));
        let u_ind = inds.pop().unwrap();
        assert_eq!(u_ind.kind, IndicationKind::Ussd as i32);
        assert_eq!(u_ind.arg0, 1);
        let popped = engine.pop_ussd(0).unwrap();
        assert_eq!(popped.mode_type, 1);
        assert_eq!(popped.message, "Saldo 1000");
        assert_eq!(engine.pop_ussd(0), None);

        // 0x003E USSD_IND with QMI 1 = NO_ACTION_REQUIRED -> Android 0 (NOTIFY)
        let mut ub_notify = TlvBuilder::new(QMI_CTRL_IND, 0, QMI_VOICE_USSD_IND);
        ub_notify.push_u8(0x01, 1); // QMI NO_ACTION_REQUIRED -> Android NOTIFY (0)
        ub_notify.push_raw(0x10, &[0x01, 4, b'D', b'o', b'n', b'e']);
        let un_frame = ub_notify.finish();
        let (unh, unp) = crate::qmi_codecs::decode_frame(&un_frame).unwrap();
        assert!(engine.handle_voice_qmi_frame(0, unh.msg_id, unh.ctrl_flags, unp, &mut inds));
        let un_ind = inds.pop().unwrap();
        assert_eq!(un_ind.kind, IndicationKind::Ussd as i32);
        assert_eq!(un_ind.arg0, 0);
        assert_eq!(engine.pop_ussd(0).unwrap().message, "Done");

        // 0x003A ORIG_USSD response with inline TLV 0x12 uss_data_info
        let mut urb = TlvBuilder::new(QMI_CTRL_RESP, 7, QMI_VOICE_ORIG_USSD);
        urb.push_raw(0x02, &[0, 0, 0, 0]);
        urb.push_raw(0x12, &[0x01, 2, b'O', b'K']);
        let ur_frame = urb.finish();
        let (urh, urp) = crate::qmi_codecs::decode_frame(&ur_frame).unwrap();
        assert!(engine.handle_voice_qmi_frame(1, urh.msg_id, urh.ctrl_flags, urp, &mut inds));
        let ur_ind = inds.pop().unwrap();
        assert_eq!(ur_ind.kind, IndicationKind::Ussd as i32);
        assert_eq!(ur_ind.slot, 1);
        assert_eq!(ur_ind.arg0, 0); // NOTIFY
        assert_eq!(engine.pop_ussd(1).unwrap().message, "OK");

        // 0x003A ORIG_USSD QMI error (res=1, err=92 QMI_ERR_SUPS_FAILURE_CAUSE, TLV 0x10 cause)
        // Must synthesize NW_RELEASE (2) so MMIDialogActivity terminates instead of hanging.
        let mut ur_err = TlvBuilder::new(QMI_CTRL_RESP, 8, QMI_VOICE_ORIG_USSD);
        ur_err.push_raw(0x02, &[1, 0, 92, 0]);
        ur_err.push_raw(0x10, &[31, 0]); // failure_cause = 31 (normal unspecified)
        let ur_err_frame = ur_err.finish();
        let (ueh, uep) = crate::qmi_codecs::decode_frame(&ur_err_frame).unwrap();
        assert!(engine.handle_voice_qmi_frame(0, ueh.msg_id, ueh.ctrl_flags, uep, &mut inds));
        let ue_ind = inds.pop().unwrap();
        assert_eq!(ue_ind.kind, IndicationKind::Ussd as i32);
        assert_eq!(ue_ind.arg0, 2); // NW_RELEASE
        assert_eq!(engine.pop_ussd(0).unwrap().mode_type, 2);

        // 0x003F USSD_RELEASE_IND -> NW_RELEASE (2)
        let ur_rel = TlvBuilder::new(QMI_CTRL_IND, 0, QMI_VOICE_USSD_RELEASE_IND).finish();
        let (urh2, urp2) = crate::qmi_codecs::decode_frame(&ur_rel).unwrap();
        assert!(engine.handle_voice_qmi_frame(0, urh2.msg_id, urh2.ctrl_flags, urp2, &mut inds));
        assert_eq!(inds.pop().unwrap().arg0, 2);
        assert_eq!(engine.pop_ussd(0).unwrap().mode_type, 2);
    }

    #[test]
    fn qmi_wms_codecs_and_mt_sms_ring_buffer() {
        // 0x004C BIND_SUBSCRIPTION: TLV 0x01 = 1-byte u8 (0 = PRIMARY, 1 = SECONDARY)
        assert_eq!(QMI_WMS_BIND_SUBSCRIPTION, 0x004C);
        let bind0 = encode_wms_bind_subscription(8, 0);
        let (hb0, pb0) = crate::qmi_codecs::decode_frame(&bind0).unwrap();
        assert_eq!(hb0.msg_id, 0x004C);
        assert_eq!(find_tlv(pb0, 0x01), Some(&[0u8][..]));
        let bind1 = encode_wms_bind_subscription(9, 1);
        let (hb1, pb1) = crate::qmi_codecs::decode_frame(&bind1).unwrap();
        assert_eq!(hb1.msg_id, 0x004C);
        assert_eq!(find_tlv(pb1, 0x01), Some(&[1u8][..]));

        // 0x0032 SET_ROUTES: count u16 LE = 6, classes 0,1,3,4,5 -> (0x00, c, 0xFF, 0x02),
        // class 2 -> (0x00, 0x02, 0x00, 0x01), plus TLV 0x10 = 0x01
        let routes = encode_wms_set_routes(10);
        let (hr, pr) = crate::qmi_codecs::decode_frame(&routes).unwrap();
        assert_eq!(hr.msg_id, QMI_WMS_SET_ROUTES);
        let route_tlv = find_tlv(pr, 0x01).unwrap();
        assert_eq!(route_tlv.len(), 2 + 6 * 4);
        assert_eq!(u16::from_le_bytes([route_tlv[0], route_tlv[1]]), 6);
        for class in 0u8..=5u8 {
            let off = 2 + (class as usize) * 4;
            if class == 2 {
                assert_eq!(&route_tlv[off..off + 4], &[0x00, 0x02, 0x00, 0x01]);
            } else {
                assert_eq!(&route_tlv[off..off + 4], &[0x00, class, 0xFF, 0x02]);
            }
        }
        assert_eq!(find_tlv(pr, 0x10), Some(&[0x01u8][..]));

        // 0x0001 SET_EVENT_REPORT: TLV 0x10=1, 0x11=1, 0x12=1
        let evt_cfg = encode_wms_set_event_report(11, true);
        let (he, pe) = crate::qmi_codecs::decode_frame(&evt_cfg).unwrap();
        assert_eq!(he.msg_id, QMI_WMS_SET_EVENT_REPORT);
        assert_eq!(find_tlv(pe, 0x10), Some(&[1u8][..]));
        assert_eq!(find_tlv(pe, 0x11), Some(&[1u8][..]));
        assert_eq!(find_tlv(pe, 0x12), Some(&[1u8][..]));

        // 0x0047 INDICATION_REGISTER: TLV 0x10=1, 0x11=1, 0x13=1, 0x15=1 (no TLV 0x12)
        let ind_reg = encode_wms_ind_register(12, true);
        let (hi, pi) = crate::qmi_codecs::decode_frame(&ind_reg).unwrap();
        assert_eq!(hi.msg_id, QMI_WMS_IND_REGISTER);
        assert_eq!(find_tlv(pi, 0x10), Some(&[1u8][..]));
        assert_eq!(find_tlv(pi, 0x11), Some(&[1u8][..]));
        assert_eq!(find_tlv(pi, 0x12), None);
        assert_eq!(find_tlv(pi, 0x13), Some(&[1u8][..]));
        assert_eq!(find_tlv(pi, 0x15), Some(&[1u8][..]));

        // 0x0020 RAW_SEND timeout = 60_000ms (3GPP TR1M)
        assert_eq!(WMS_RAW_SEND_TIMEOUT_MS, 60_000);

        // 0x0020 RAW_SEND normal CS sendSms: TLV 0x13=0, TLV 0x17=0u32 LE, no 0x12/0x14/0x15
        let raw_send = encode_wms_raw_send_hex(13, "", "11000A81").unwrap();
        let (h, p) = crate::qmi_codecs::decode_frame(&raw_send).unwrap();
        assert_eq!(h.msg_id, QMI_WMS_RAW_SEND);
        let tlv01 = find_tlv(p, 0x01).unwrap();
        assert_eq!(tlv01[0], WMS_FORMAT_GW_PP);
        assert_eq!(u16::from_le_bytes([tlv01[1], tlv01[2]]), 5);
        assert_eq!(&tlv01[3..], &[0x00, 0x11, 0x00, 0x0A, 0x81]);
        assert_eq!(find_tlv(p, 0x12), None);
        assert_eq!(find_tlv(p, 0x13), Some(&[0x00u8][..]));
        assert_eq!(find_tlv(p, 0x14), None);
        assert_eq!(find_tlv(p, 0x15), None);
        assert_eq!(find_tlv(p, 0x17), Some(&0u32.to_le_bytes()[..]));

        // 0x0020 RAW_SEND CS sendSmsExpectMore: TLV 0x12=5, TLV 0x13=0, TLV 0x17=1u32 LE
        let raw_more = encode_wms_raw_send_hex_ex(
            13,
            "",
            "11000A81",
            WmsRawSendOptions {
                sms_on_ims: false,
                expect_more: true,
                retry: false,
                message_ref: 0,
            },
        )
        .unwrap();
        let (_, pm) = crate::qmi_codecs::decode_frame(&raw_more).unwrap();
        assert_eq!(find_tlv(pm, 0x12), Some(&[5u8][..]));
        assert_eq!(find_tlv(pm, 0x13), Some(&[0x00u8][..]));
        assert_eq!(find_tlv(pm, 0x17), Some(&1u32.to_le_bytes()[..]));

        // 0x0020 RAW_SEND IMS initial & IMS retry
        let raw_ims = encode_wms_raw_send_hex_ex(
            13,
            "",
            "11000A81",
            WmsRawSendOptions {
                sms_on_ims: true,
                expect_more: false,
                retry: false,
                message_ref: 0,
            },
        )
        .unwrap();
        let (_, pims) = crate::qmi_codecs::decode_frame(&raw_ims).unwrap();
        assert_eq!(find_tlv(pims, 0x12), None);
        assert_eq!(find_tlv(pims, 0x13), Some(&[0x01u8][..]));
        assert_eq!(find_tlv(pims, 0x14), None);
        assert_eq!(find_tlv(pims, 0x15), None);
        assert_eq!(find_tlv(pims, 0x17), None);

        let raw_ims_retry = encode_wms_raw_send_hex_ex(
            13,
            "",
            "11000A81",
            WmsRawSendOptions {
                sms_on_ims: true,
                expect_more: false,
                retry: true,
                message_ref: 42,
            },
        )
        .unwrap();
        let (_, pir) = crate::qmi_codecs::decode_frame(&raw_ims_retry).unwrap();
        assert_eq!(find_tlv(pir, 0x13), Some(&[0x01u8][..]));
        assert_eq!(find_tlv(pir, 0x14), Some(&[0x01u8][..]));
        assert_eq!(find_tlv(pir, 0x15), Some(&42u32.to_le_bytes()[..]));
        assert_eq!(find_tlv(pir, 0x17), None);

        // 0x0037 SEND_ACK: TLV 0x01 = [txn_id LE (4B), protocol=0x01, success], TLV 0x12 = sms_on_ims
        let ack = encode_wms_send_ack(14, 0x1234_5678, true, None);
        let (h, p) = crate::qmi_codecs::decode_frame(&ack).unwrap();
        assert_eq!(h.msg_id, QMI_WMS_SEND_ACK);
        assert_eq!(find_tlv(p, 0x01), Some(&[0x78, 0x56, 0x34, 0x12, WMS_DOMAIN_GW, 1][..]));
        assert_eq!(find_tlv(p, 0x10), None);
        assert_eq!(find_tlv(p, 0x11), None);
        assert_eq!(find_tlv(p, 0x12), Some(&[0x00u8][..]));

        // Failure with 0xD3 -> rp_cause=0x16, tp_cause=0xD3 in TLV 0x11 (never TLV 0x10)
        let nack_mem = encode_wms_send_ack(15, 0x1234_5678, false, Some(0x00D3));
        let (_, pn_mem) = crate::qmi_codecs::decode_frame(&nack_mem).unwrap();
        assert_eq!(find_tlv(pn_mem, 0x01), Some(&[0x78, 0x56, 0x34, 0x12, WMS_DOMAIN_GW, 0][..]));
        assert_eq!(find_tlv(pn_mem, 0x10), None);
        assert_eq!(find_tlv(pn_mem, 0x11), Some(&[0x16u8, 0xD3u8][..]));
        assert_eq!(find_tlv(pn_mem, 0x12), Some(&[0x00u8][..]));

        // Failure with other cause over IMS -> rp_cause=0x6F, tp_cause=0xFE, TLV 0x12=0x01
        let nack_ims = encode_wms_send_ack_ex(16, 0x1234_5678, false, Some(0x00FE), true);
        let (_, pn_ims) = crate::qmi_codecs::decode_frame(&nack_ims).unwrap();
        assert_eq!(find_tlv(pn_ims, 0x10), None);
        assert_eq!(find_tlv(pn_ims, 0x11), Some(&[0x6Fu8, 0xFEu8][..]));
        assert_eq!(find_tlv(pn_ims, 0x12), Some(&[0x01u8][..]));

        // 0x0034 GET_SMSC_ADDRESS decode: 3-byte ASCII type + u8 len + digits[len]
        let mut smsc_rb = TlvBuilder::new(QMI_CTRL_RESP, 17, QMI_WMS_GET_SMSC_ADDRESS);
        smsc_rb.push_raw(0x02, &[0, 0, 0, 0]);
        let mut smsc_tlv = Vec::new();
        smsc_tlv.extend_from_slice(b"145");
        smsc_tlv.push(14);
        smsc_tlv.extend_from_slice(b"+6281100000000");
        smsc_rb.push_raw(0x01, &smsc_tlv);
        let smsc_resp_frame = smsc_rb.finish();
        let (_, smsc_resp_p) = crate::qmi_codecs::decode_frame(&smsc_resp_frame).unwrap();
        let smsc_decoded = decode_wms_get_smsc_address(smsc_resp_p).unwrap();
        assert_eq!(smsc_decoded.addr_type, "145");
        assert_eq!(smsc_decoded.digits, "+6281100000000");

        // 0x0035 SET_SMSC_ADDRESS encode: raw ASCII digits in TLV 0x01 + optional 3-char type in TLV 0x10
        let set_smsc = encode_wms_set_smsc_address(18, "145", "+6281100000000");
        let (hss, pss) = crate::qmi_codecs::decode_frame(&set_smsc).unwrap();
        assert_eq!(hss.msg_id, QMI_WMS_SET_SMSC_ADDRESS);
        assert_eq!(find_tlv(pss, 0x01), Some(b"+6281100000000".as_slice()));
        assert_eq!(find_tlv(pss, 0x10), Some(b"145".as_slice()));

        let set_smsc_notype = encode_wms_set_smsc_address(19, "", "+6281100000000");
        let (_, pss2) = crate::qmi_codecs::decode_frame(&set_smsc_notype).unwrap();
        assert_eq!(find_tlv(pss2, 0x01), Some(b"+6281100000000".as_slice()));
        assert_eq!(find_tlv(pss2, 0x10), None);

        // parse_smsc_input
        assert_eq!(
            parse_smsc_input("\"+6281100000000\",145"),
            (String::from("145"), String::from("+6281100000000"))
        );
        assert_eq!(
            parse_smsc_input("+6281100000000"),
            (String::from("145"), String::from("+6281100000000"))
        );

        // 0x0001 EVENT_REPORT_IND (TLV 0x11 transfer_route_mt_message & TLV 0x10 fallback)
        let mut b = TlvBuilder::new(QMI_CTRL_IND, 0, QMI_WMS_EVENT_REPORT_IND);
        // ack_ind=0x00, txn_id=42 (LE), format=6, len=4, pdu=[0x00, 0x04, 0xAA, 0xBB]
        b.push_raw(0x11, &[0x00, 42, 0, 0, 0, WMS_FORMAT_GW_PP, 3, 0, 0x04, 0xAA, 0xBB]);
        let ind_frame = b.finish();
        let (ih, ip) = crate::qmi_codecs::decode_frame(&ind_frame).unwrap();

        let mut engine = VoiceSmsEngine::new();
        let mut inds = IndicationQueue::new();
        let mut mt_q = MtSmsPduQueue::new();
        assert!(engine.handle_wms_qmi_frame(0, ih.msg_id, ih.ctrl_flags, ip, &mut inds, &mut mt_q));
        assert_eq!(engine.last_mt_sms_txn(0), Some(42));

        let ind = inds.pop().unwrap();
        assert_eq!(ind.kind, IndicationKind::NewSms as i32);
        let rec = mt_q.pop_for_slot(0).unwrap();
        assert_eq!(rec.transaction_id, 42);
        assert_eq!(rec.raw_bytes(), &[0x00, 0x04, 0xAA, 0xBB]);
        assert_eq!(rec.hex_str(), Some("0004AABB"));

        // TLV 0x10 fallback decode
        let mut b10 = TlvBuilder::new(QMI_CTRL_IND, 0, QMI_WMS_EVENT_REPORT_IND);
        b10.push_raw(0x10, &[0x00, 99, 0, 0, 0, WMS_FORMAT_GW_PP, 2, 0, 0xDE, 0xAD]);
        let f10 = b10.finish();
        let (_, p10) = crate::qmi_codecs::decode_frame(&f10).unwrap();
        let mt10 = decode_wms_event_report_ind(p10).unwrap();
        assert_eq!(mt10.transaction_id, 99);
        assert_eq!(mt10.hex_pdu, "00DEAD");

        // QMI_CTRL_RESP logged and handled (not silently dropped)
        assert!(engine.handle_wms_qmi_frame(0, QMI_WMS_SET_ROUTES, QMI_CTRL_RESP, smsc_resp_p, &mut inds, &mut mt_q));
    }

    #[test]
    fn qmi_wms_raw_send_resp_mapping_rules() {
        // 1. Success with valid TP-MR = 0 must NOT be clamped to 1
        let mut rb_ok0 = TlvBuilder::new(QMI_CTRL_RESP, 1, QMI_WMS_RAW_SEND);
        rb_ok0.push_raw(0x02, &[0, 0, 0, 0]);
        rb_ok0.push_u16(0x01, 0);
        let f = rb_ok0.finish();
        let (_, p) = crate::qmi_codecs::decode_frame(&f).unwrap();
        let out = map_wms_send_resp(0, 99, decode_wms_raw_send_resp(p));
        assert_eq!(out.radio_error, RADIO_ERROR_NONE);
        assert_eq!(out.message_ref, 0);
        assert_eq!(out.error_code, -1);

        // 2. Failure with 0x0036 + TLV 0x12 (3-byte u16 LE rp_cause + u8 tp_cause) -> retry on rp_cause in {38, 41, 42, 69}
        for rp in [38u16, 41, 42, 69] {
            let mut rb = TlvBuilder::new(QMI_CTRL_RESP, 2, QMI_WMS_RAW_SEND);
            rb.push_raw(0x02, &[1, 0, 0x36, 0x00]); // QMI_ERR_CAUSE_CODE
            rb.push_u16(0x10, 0x002A);
            rb.push_u8(0x11, 0x01); // permanent, but rp_cause triggers retry
            let rp_le = rp.to_le_bytes();
            rb.push_raw(0x12, &[rp_le[0], rp_le[1], 0xFF]);
            let fr = rb.finish();
            let (_, pr) = crate::qmi_codecs::decode_frame(&fr).unwrap();
            let parsed = decode_wms_raw_send_resp(pr);
            assert_eq!(parsed.rp_cause, Some(rp));
            assert_eq!(parsed.tp_cause, Some(0xFF));
            let o = map_wms_send_resp(0, 1, parsed);
            assert_eq!(o.radio_error, RADIO_ERROR_SMS_SEND_FAIL_RETRY);
            assert_eq!(o.error_code, i32::from(rp));
        }

        // 3. Failure with 0x0036 + TLV 0x11 == 0x00 (TEMPORARY) using TLV 0x10 fallback when TLV 0x12 absent
        let mut rb_tmp = TlvBuilder::new(QMI_CTRL_RESP, 3, QMI_WMS_RAW_SEND);
        rb_tmp.push_raw(0x02, &[1, 0, 0x36, 0x00]);
        rb_tmp.push_u16(0x10, 0x001B);
        rb_tmp.push_u8(0x11, 0x00);
        let fr_tmp = rb_tmp.finish();
        let (_, pr_tmp) = crate::qmi_codecs::decode_frame(&fr_tmp).unwrap();
        let o_tmp = map_wms_send_resp(0, 1, decode_wms_raw_send_resp(pr_tmp));
        assert_eq!(o_tmp.radio_error, RADIO_ERROR_SMS_SEND_FAIL_RETRY);
        assert_eq!(o_tmp.error_code, 0x001B);

        // 4. Failure with 0x0036 + TLV 0x12.tp_cause == 0xC5 -> RadioError::NONE (0)
        let mut rb_c5 = TlvBuilder::new(QMI_CTRL_RESP, 4, QMI_WMS_RAW_SEND);
        rb_c5.push_raw(0x02, &[1, 0, 0x36, 0x00]);
        rb_c5.push_u16(0x01, 55);
        rb_c5.push_raw(0x12, &[0x29, 0x00, 0xC5]);
        let fr_c5 = rb_c5.finish();
        let (_, pr_c5) = crate::qmi_codecs::decode_frame(&fr_c5).unwrap();
        let o_c5 = map_wms_send_resp(0, 1, decode_wms_raw_send_resp(pr_c5));
        assert_eq!(o_c5.radio_error, RADIO_ERROR_NONE);
        assert_eq!(o_c5.message_ref, 55);
        assert_eq!(o_c5.error_code, 0x0029);

        // 5. Failure with qmi_error in {0x0002, 0x0034, 0x0035, 0x0046} -> SMS_SEND_FAIL_RETRY, error_code = -1
        for err in [0x0002u16, 0x0034, 0x0035, 0x0046] {
            let o = map_wms_send_resp(
                0,
                1,
                WmsRawSendResp {
                    qmi_result: 1,
                    qmi_error: err,
                    rp_cause: Some(41),
                    ..Default::default()
                },
            );
            assert_eq!(o.radio_error, RADIO_ERROR_SMS_SEND_FAIL_RETRY);
            assert_eq!(o.error_code, -1);
            if err == 0x0046 {
                assert_eq!(o.message_ref, -1);
            } else {
                assert_eq!(o.message_ref, 0);
            }
        }

        // 6. Failure with 0x0038 + TLV 0x13 == 0x00 (TEMPORARY) -> retry; 0x01 -> generic failure; error_code = -1
        let mut rb_38_tmp = TlvBuilder::new(QMI_CTRL_RESP, 5, QMI_WMS_RAW_SEND);
        rb_38_tmp.push_raw(0x02, &[1, 0, 0x38, 0x00]);
        rb_38_tmp.push_u8(0x13, 0x00);
        let fr_38 = rb_38_tmp.finish();
        let (_, pr_38) = crate::qmi_codecs::decode_frame(&fr_38).unwrap();
        let o_38 = map_wms_send_resp(0, 1, decode_wms_raw_send_resp(pr_38));
        assert_eq!(o_38.radio_error, RADIO_ERROR_SMS_SEND_FAIL_RETRY);
        assert_eq!(o_38.error_code, -1);

        let o_38_perm = map_wms_send_resp(
            0,
            1,
            WmsRawSendResp {
                qmi_result: 1,
                qmi_error: 0x0038,
                error_type: Some(0x01),
                ..Default::default()
            },
        );
        assert_eq!(o_38_perm.radio_error, RADIO_ERROR_GENERIC_FAILURE);
        assert_eq!(o_38_perm.error_code, -1);

        // 7. Failure with 0x0062 -> FDN_CHECK_FAILURE (14), error_code = -1
        let o_fdn = map_wms_send_resp(
            0,
            1,
            WmsRawSendResp {
                qmi_result: 1,
                qmi_error: 0x0062,
                ..Default::default()
            },
        );
        assert_eq!(o_fdn.radio_error, RADIO_ERROR_FDN_CHECK_FAILURE);
        assert_eq!(o_fdn.error_code, -1);

        // 8. Generic QMI error (e.g. 0x0003) -> GENERIC_FAILURE (2), error_code = -1 (never leaks raw QMI error)
        let o_gen = map_wms_send_resp(
            0,
            1,
            WmsRawSendResp {
                qmi_result: 1,
                qmi_error: 0x0003,
                cause_code: Some(0x002A),
                error_class: Some(0x00),
                ..Default::default()
            },
        );
        assert_eq!(o_gen.radio_error, RADIO_ERROR_GENERIC_FAILURE);
        assert_eq!(o_gen.error_code, -1);
    }
}
