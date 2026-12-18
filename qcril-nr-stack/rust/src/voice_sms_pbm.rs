//! Voice, SMS retry policy, PBM Emergency Call Codes (ECC), and IMS audio state.
//!
//! Mirrors stock QCRIL-NR domain behavior for:
//! - PBM ECC table population & lookup (`RilPbmFillEccMap`)
//! - Bounded SMS retry policy (`xiaomi_qcril_sms_retry_need`)
//! - Per-slot `/imsradio<id>` registration and `/slot<id+1>` audio codec/call state

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

/// Maximum length of an ECC dial string stored in [`EccEntry`].
pub const ECC_MAX_NUMBER_LEN: usize = 16;

/// Maximum number of ECC entries tracked in [`EccMap`].
pub const ECC_MAP_MAX_ENTRIES: usize = 128;

/// 3GPP TS 24.008 emergency service category bitmasks.
pub const ECC_CATEGORY_UNSPECIFIED: u8 = 0x00;
pub const ECC_CATEGORY_POLICE: u8 = 0x01;
pub const ECC_CATEGORY_AMBULANCE: u8 = 0x02;
pub const ECC_CATEGORY_FIRE_BRIGADE: u8 = 0x04;
pub const ECC_CATEGORY_MARINE_GUARD: u8 = 0x08;
pub const ECC_CATEGORY_MOUNTAIN_RESCUE: u8 = 0x10;

/// Single Phonebook Manager (PBM) emergency call code entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EccEntry {
    pub number: [u8; ECC_MAX_NUMBER_LEN],
    pub number_len: u8,
    pub category: u8,
    pub mcc: u16,
    pub mnc: u16,
}

impl EccEntry {
    /// Creates a validated `EccEntry` from an ASCII dial string.
    ///
    /// Returns `None` if `number` is empty, exceeds 16 bytes, or contains
    /// characters outside `0..=9`, `+`, `*`, `#`.
    pub fn new(number: &[u8], category: u8, mcc: u16, mnc: u16) -> Option<Self> {
        if number.is_empty() || number.len() > ECC_MAX_NUMBER_LEN {
            return None;
        }
        if !number
            .iter()
            .all(|&b| b.is_ascii_digit() || matches!(b, b'+' | b'*' | b'#'))
        {
            return None;
        }
        let mut buf = [0u8; ECC_MAX_NUMBER_LEN];
        buf[..number.len()].copy_from_slice(number);
        Some(Self {
            number: buf,
            number_len: number.len() as u8,
            category,
            mcc,
            mnc,
        })
    }

    /// Returns the active dial string slice.
    pub fn number_bytes(&self) -> &[u8] {
        let len = (self.number_len as usize).min(ECC_MAX_NUMBER_LEN);
        &self.number[..len]
    }
}

/// Emergency Call Code map mirroring `RilPbmFillEccMap`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EccMap {
    entries: Vec<EccEntry>,
}

impl EccMap {
    /// Creates an empty ECC map.
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    /// Creates an ECC map pre-populated with universal 3GPP emergency numbers
    /// (`112`, `911`) that match any MCC/MNC (`mcc = 0, mnc = 0`).
    pub fn with_default_3gpp_entries() -> Self {
        let mut map = Self::new();
        let all_cats = ECC_CATEGORY_POLICE | ECC_CATEGORY_AMBULANCE | ECC_CATEGORY_FIRE_BRIGADE;
        let _ = map.fill_ecc_entry(b"112", all_cats, 0, 0);
        let _ = map.fill_ecc_entry(b"911", all_cats, 0, 0);
        map
    }

    /// Populates or updates an ECC entry in the map, mirroring `RilPbmFillEccMap`.
    ///
    /// - Trims surrounding ASCII whitespace before validating.
    /// - If an entry with the same `(number, mcc, mnc)` already exists, merges
    ///   its `category` bitmask via bitwise OR.
    /// - Returns `false` if the number is invalid or the map is at capacity.
    pub fn fill_ecc_entry(&mut self, number: &[u8], category: u8, mcc: u16, mnc: u16) -> bool {
        let trimmed = trim_ascii_whitespace(number);
        let entry = match EccEntry::new(trimmed, category, mcc, mnc) {
            Some(e) => e,
            None => return false,
        };

        if let Some(existing) = self.entries.iter_mut().find(|e| {
            e.number_bytes() == entry.number_bytes() && e.mcc == entry.mcc && e.mnc == entry.mnc
        }) {
            existing.category |= entry.category;
            return true;
        }

        if self.entries.len() >= ECC_MAP_MAX_ENTRIES {
            return false;
        }

        self.entries.push(entry);
        true
    }

    /// Looks up the first matching ECC entry for `number` under an optional PLMN.
    ///
    /// Matching rules:
    /// - Universal entries (`entry.mcc == 0`) match regardless of `mcc`/`mnc`.
    /// - Country-wide entries (`entry.mcc != 0 && entry.mnc == 0`) match any
    ///   MNC within that MCC.
    /// - Operator-specific entries require both `mcc` and `mnc` to match when
    ///   provided; if `mcc` is `None`, any stored entry for `number` matches.
    pub fn lookup(&self, number: &[u8], mcc: Option<u16>, mnc: Option<u16>) -> Option<&EccEntry> {
        let trimmed = trim_ascii_whitespace(number);
        if trimmed.is_empty() {
            return None;
        }
        self.entries.iter().find(|entry| {
            if entry.number_bytes() != trimmed {
                return false;
            }
            if entry.mcc == 0 {
                return true;
            }
            match mcc {
                None => true,
                Some(query_mcc) => {
                    if entry.mcc != query_mcc {
                        return false;
                    }
                    entry.mnc == 0 || mnc.is_none() || mnc == Some(entry.mnc)
                }
            }
        })
    }

    /// Returns `true` if `number` is recognized as an emergency number for the
    /// given optional MCC/MNC.
    pub fn is_emergency_number(&self, number: &[u8], mcc: Option<u16>, mnc: Option<u16>) -> bool {
        self.lookup(number, mcc, mnc).is_some()
    }

    /// Returns all currently stored ECC entries.
    pub fn entries(&self) -> &[EccEntry] {
        &self.entries
    }

    /// Returns the number of stored ECC entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if no ECC entries are stored.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Removes all ECC entries (e.g. on SIM hot-swap / card absent).
    pub fn clear(&mut self) {
        self.entries.clear();
    }
}

fn trim_ascii_whitespace(mut slice: &[u8]) -> &[u8] {
    while let Some((&first, rest)) = slice.split_first() {
        if first.is_ascii_whitespace() {
            slice = rest;
        } else {
            break;
        }
    }
    while let Some((&last, rest)) = slice.split_last() {
        if last.is_ascii_whitespace() {
            slice = rest;
        } else {
            break;
        }
    }
    slice
}

// ---------------------------------------------------------------------------
// Bounded SMS Retry Policy (`xiaomi_qcril_sms_retry_need` mirror)
// ---------------------------------------------------------------------------

/// Maximum number of automatic SMS resend attempts before failing permanently.
pub const SMS_MAX_RETRIES: u8 = 3;

/// QMI WMS / 3GPP2 SMS error class constants.
pub const SMS_ERR_CLASS_NONE: i32 = 0;
pub const SMS_ERR_CLASS_TEMPORARY: i32 = 2;
pub const SMS_ERR_CLASS_PERMANENT: i32 = 3;

/// Transient 3GPP TS 24.011 RP-Cause / WMS cause codes eligible for retry.
pub const SMS_CAUSE_NETWORK_OUT_OF_ORDER: i32 = 38;
pub const SMS_CAUSE_TEMPORARY_FAILURE: i32 = 41;
pub const SMS_CAUSE_CONGESTION: i32 = 42;
pub const SMS_CAUSE_RESOURCES_UNAVAILABLE: i32 = 47;
pub const SMS_CAUSE_RADIO_INTERFACE_ERROR: i32 = 331;
pub const SMS_CAUSE_NO_NETWORK_RESPONSE: i32 = 332;

/// Outcome of evaluating the bounded SMS retry policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SmsRetryDecision {
    /// Retry should be scheduled with the given 1-based attempt index and backoff.
    Retry { next_attempt: u8, backoff_ms: u32 },
    /// No error occurred; message succeeded.
    NoRetryNeeded,
    /// Permanent or non-retryable error class/cause.
    DoNotRetryPermanent,
    /// Retry budget (`SMS_MAX_RETRIES`) has been exhausted.
    DoNotRetryExhausted,
}

impl SmsRetryDecision {
    /// Returns `true` when the decision recommends retrying transmission.
    pub fn should_retry(self) -> bool {
        matches!(self, Self::Retry { .. })
    }
}

/// Evaluates whether a failed MO SMS should be retried under the bounded policy
/// mirroring `xiaomi_qcril_sms_retry_need`.
pub fn evaluate_sms_retry(error_class: i32, cause_code: i32, retry_count: u8) -> SmsRetryDecision {
    if error_class == SMS_ERR_CLASS_NONE && cause_code == 0 {
        return SmsRetryDecision::NoRetryNeeded;
    }
    if retry_count >= SMS_MAX_RETRIES {
        return SmsRetryDecision::DoNotRetryExhausted;
    }
    if error_class == SMS_ERR_CLASS_PERMANENT {
        return SmsRetryDecision::DoNotRetryPermanent;
    }

    let retryable = error_class == SMS_ERR_CLASS_TEMPORARY || is_transient_sms_cause(cause_code);
    if !retryable {
        return SmsRetryDecision::DoNotRetryPermanent;
    }

    let next_attempt = retry_count + 1;
    // Bounded exponential backoff: 2000ms, 4000ms, 8000ms.
    let backoff_ms = 2_000u32 << retry_count;
    SmsRetryDecision::Retry {
        next_attempt,
        backoff_ms,
    }
}

/// Boolean helper mirroring `xiaomi_qcril_sms_retry_need`.
pub fn should_retry_sms(error_class: i32, cause_code: i32, retry_count: u8) -> bool {
    evaluate_sms_retry(error_class, cause_code, retry_count).should_retry()
}

fn is_transient_sms_cause(cause_code: i32) -> bool {
    matches!(
        cause_code,
        SMS_CAUSE_NETWORK_OUT_OF_ORDER
            | SMS_CAUSE_TEMPORARY_FAILURE
            | SMS_CAUSE_CONGESTION
            | SMS_CAUSE_RESOURCES_UNAVAILABLE
            | 96..=111
            | SMS_CAUSE_RADIO_INTERFACE_ERROR
            | SMS_CAUSE_NO_NETWORK_RESPONSE
    )
}

// ---------------------------------------------------------------------------
// IMS Radio & Per-Slot Audio Codec / Call State
// ---------------------------------------------------------------------------

/// Registration state for `/imsradio<id>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImsRegState {
    NotRegistered,
    Registering,
    Registered,
    Deregistering,
}

/// Active voice audio codec reported on `/slot<id+1>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AudioCodec {
    None,
    AmrNb,
    AmrWb,
    EvsNb,
    EvsWb,
    EvsSwb,
    EvsFb,
    G711,
}

/// Voice call lifecycle state for `/slot<id+1>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VoiceCallState {
    Idle,
    Dialing,
    Alerting,
    Active,
    Holding,
    Disconnecting,
}

/// Tracks `/imsradio<id>` registration and `/slot<id+1>` audio codec/call state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImsAudioState {
    pub slot_id: u8,
    pub reg_state: ImsRegState,
    pub voice_over_ims_capable: bool,
    pub codec: AudioCodec,
    pub call_state: VoiceCallState,
    pub active_call_count: u8,
    pub muted: bool,
}

impl ImsAudioState {
    /// Creates an idle, unregistered `ImsAudioState` for 0-based `slot_id`.
    pub fn new(slot_id: u8) -> Self {
        Self {
            slot_id,
            reg_state: ImsRegState::NotRegistered,
            voice_over_ims_capable: false,
            codec: AudioCodec::None,
            call_state: VoiceCallState::Idle,
            active_call_count: 0,
            muted: false,
        }
    }

    /// Returns the Binder/AIDL instance name `/imsradio<id>` (0-based slot).
    pub fn ims_radio_instance(&self) -> String {
        format!("/imsradio{}", self.slot_id)
    }

    /// Returns the audio HAL slot path `/slot<id+1>` (1-based slot).
    pub fn audio_slot_instance(&self) -> String {
        format!("/slot{}", u16::from(self.slot_id) + 1)
    }

    /// Updates `/imsradio<id>` registration and VoIMS capability state.
    pub fn set_registration(&mut self, reg_state: ImsRegState, voice_over_ims_capable: bool) {
        self.reg_state = reg_state;
        self.voice_over_ims_capable =
            reg_state == ImsRegState::Registered && voice_over_ims_capable;
    }

    /// Returns `true` when `/imsradio<id>` is registered.
    pub fn is_registered(&self) -> bool {
        self.reg_state == ImsRegState::Registered
    }

    /// Updates `/slot<id+1>` call state, audio codec, and active call count.
    pub fn update_call(
        &mut self,
        call_state: VoiceCallState,
        codec: AudioCodec,
        active_call_count: u8,
    ) {
        self.call_state = call_state;
        self.codec = codec;
        self.active_call_count = active_call_count;
        if call_state == VoiceCallState::Idle {
            self.codec = AudioCodec::None;
            self.active_call_count = 0;
            self.muted = false;
        }
    }

    /// Sets the uplink audio mute flag on `/slot<id+1>`.
    pub fn set_muted(&mut self, muted: bool) {
        self.muted = muted;
    }

    /// Resets call and audio codec state to idle.
    pub fn reset_call(&mut self) {
        self.call_state = VoiceCallState::Idle;
        self.codec = AudioCodec::None;
        self.active_call_count = 0;
        self.muted = false;
    }

    /// Returns `true` if a voice audio path is currently active with a valid codec.
    pub fn is_voice_audio_active(&self) -> bool {
        matches!(
            self.call_state,
            VoiceCallState::Dialing | VoiceCallState::Alerting | VoiceCallState::Active
        ) && self.codec != AudioCodec::None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ecc_map_fill_deduplicates_merges_categories_and_matches_plmn() {
        let mut map = EccMap::with_default_3gpp_entries();
        assert_eq!(map.len(), 2);
        assert!(map.is_emergency_number(b"112", Some(510), Some(10)));
        assert!(map.is_emergency_number(b"911", Some(310), Some(260)));

        // Indonesia police (110) country-wide (MCC=510, MNC=0).
        assert!(map.fill_ecc_entry(b" 110 ", ECC_CATEGORY_POLICE, 510, 0));
        // Duplicate (110, 510, 0) merges category bitmask instead of duplicating.
        assert!(map.fill_ecc_entry(b"110", ECC_CATEGORY_AMBULANCE, 510, 0));
        assert_eq!(map.len(), 3);

        let entry = map
            .lookup(b"110", Some(510), Some(10))
            .expect("110 matches MCC 510");
        assert_eq!(entry.number_bytes(), b"110");
        assert_eq!(entry.category, ECC_CATEGORY_POLICE | ECC_CATEGORY_AMBULANCE);

        // Should NOT match a different MCC.
        assert!(!map.is_emergency_number(b"110", Some(310), Some(260)));
        // Matches when MCC is unknown (no SIM / camp-limited).
        assert!(map.is_emergency_number(b"110", None, None));

        // Operator-specific entry (MCC=510, MNC=10).
        assert!(map.fill_ecc_entry(b"118", ECC_CATEGORY_AMBULANCE, 510, 10));
        assert!(map.is_emergency_number(b"118", Some(510), Some(10)));
        assert!(!map.is_emergency_number(b"118", Some(510), Some(11)));
    }

    #[test]
    fn ecc_map_rejects_invalid_and_oversized_numbers() {
        let mut map = EccMap::new();
        assert!(!map.fill_ecc_entry(b"", ECC_CATEGORY_POLICE, 0, 0));
        assert!(!map.fill_ecc_entry(b"   ", ECC_CATEGORY_POLICE, 0, 0));
        assert!(!map.fill_ecc_entry(b"112abc", ECC_CATEGORY_POLICE, 0, 0));
        assert!(!map.fill_ecc_entry(b"12345678901234567", ECC_CATEGORY_POLICE, 0, 0));
        assert!(map.is_empty());

        // Exactly 16 bytes with dial characters is valid.
        assert!(map.fill_ecc_entry(b"+1234567890123*#", ECC_CATEGORY_FIRE_BRIGADE, 0, 0));
        assert_eq!(map.len(), 1);
        map.clear();
        assert!(map.is_empty());
    }

    #[test]
    fn sms_retry_policy_is_bounded_and_respects_error_class() {
        // Success -> no retry.
        assert_eq!(
            evaluate_sms_retry(SMS_ERR_CLASS_NONE, 0, 0),
            SmsRetryDecision::NoRetryNeeded
        );
        assert!(!should_retry_sms(SMS_ERR_CLASS_NONE, 0, 0));

        // Temporary error class retries up to SMS_MAX_RETRIES (0, 1, 2 -> true; 3 -> false).
        assert_eq!(
            evaluate_sms_retry(SMS_ERR_CLASS_TEMPORARY, 0, 0),
            SmsRetryDecision::Retry {
                next_attempt: 1,
                backoff_ms: 2_000,
            }
        );
        assert!(should_retry_sms(SMS_ERR_CLASS_TEMPORARY, 0, 1));
        assert_eq!(
            evaluate_sms_retry(SMS_ERR_CLASS_TEMPORARY, 0, 2),
            SmsRetryDecision::Retry {
                next_attempt: 3,
                backoff_ms: 8_000,
            }
        );
        assert_eq!(
            evaluate_sms_retry(SMS_ERR_CLASS_TEMPORARY, 0, SMS_MAX_RETRIES),
            SmsRetryDecision::DoNotRetryExhausted
        );
        assert!(!should_retry_sms(SMS_ERR_CLASS_TEMPORARY, 0, SMS_MAX_RETRIES));

        // Permanent error class never retries even with a transient cause code.
        assert_eq!(
            evaluate_sms_retry(SMS_ERR_CLASS_PERMANENT, SMS_CAUSE_TEMPORARY_FAILURE, 0),
            SmsRetryDecision::DoNotRetryPermanent
        );
        assert!(!should_retry_sms(
            SMS_ERR_CLASS_PERMANENT,
            SMS_CAUSE_TEMPORARY_FAILURE,
            0
        ));

        // Transient RP/WMS cause codes retry under non-permanent class.
        assert!(should_retry_sms(SMS_ERR_CLASS_NONE, SMS_CAUSE_CONGESTION, 0));
        assert!(should_retry_sms(
            SMS_ERR_CLASS_NONE,
            SMS_CAUSE_NO_NETWORK_RESPONSE,
            2
        ));
        assert!(!should_retry_sms(
            SMS_ERR_CLASS_NONE,
            SMS_CAUSE_NO_NETWORK_RESPONSE,
            3
        ));

        // Non-transient cause code does not retry.
        assert!(!should_retry_sms(SMS_ERR_CLASS_NONE, 1, 0));
    }

    #[test]
    fn ims_audio_state_tracks_imsradio_and_slot_instances() {
        let mut s0 = ImsAudioState::new(0);
        let s1 = ImsAudioState::new(1);

        assert_eq!(s0.ims_radio_instance(), "/imsradio0");
        assert_eq!(s0.audio_slot_instance(), "/slot1");
        assert_eq!(s1.ims_radio_instance(), "/imsradio1");
        assert_eq!(s1.audio_slot_instance(), "/slot2");

        assert!(!s0.is_registered());
        assert!(!s0.is_voice_audio_active());

        s0.set_registration(ImsRegState::Registered, true);
        assert!(s0.is_registered());
        assert!(s0.voice_over_ims_capable);

        s0.update_call(VoiceCallState::Active, AudioCodec::EvsSwb, 1);
        assert!(s0.is_voice_audio_active());
        s0.set_muted(true);
        assert!(s0.muted);

        s0.reset_call();
        assert_eq!(s0.call_state, VoiceCallState::Idle);
        assert_eq!(s0.codec, AudioCodec::None);
        assert_eq!(s0.active_call_count, 0);
        assert!(!s0.muted);
        assert!(!s0.is_voice_audio_active());

        // Registration drop clears voice_over_ims_capable.
        s0.set_registration(ImsRegState::NotRegistered, true);
        assert!(!s0.is_registered());
        assert!(!s0.voice_over_ims_capable);
    }
}
