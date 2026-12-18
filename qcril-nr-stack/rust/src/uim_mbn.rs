//! UIM, GSTK (SIM Application Toolkit), and MBN (Modem Binary) modules for the
//! Yasvara Full-OSS Rust QCRIL-NR modem stack (Poco F7 / `onyx`, DSDS).
//!
//! Designed for `#![no_std]` environments with zero heap allocation and deterministic
//! bounded buffers. Implements the Ghidra-verified:
//! - DSDS 2-slot SIM status tracking and bounded APDU/PIN request queue (`UimEngine` / `UimModule`)
//! - Proactive STK command & terminal response session state machine (`GstkEngine` / `GstkModule`)
//! - Two-endpoint QMI PDC + DMS readiness barrier and instance-0-only guard (`MbnEngine` / `MbnModule`)

/// Maximum number of SIM slots supported on Poco F7 (`onyx`, DSDS).
pub const MAX_SIM_SLOTS: usize = 2;

/// Maximum ICCID length in bytes (ITU-T E.118 / 3GPP TS 31.102).
pub const MAX_ICCID_LEN: usize = 20;

/// Bounded capacity of the UIM APDU/PIN request FIFO queue.
pub const MAX_UIM_QUEUE_LEN: usize = 16;

/// Maximum short-form ISO 7816-4 APDU payload length (5 header + 255 data + 1 Le).
pub const MAX_APDU_LEN: usize = 261;

/// Maximum length of a QMI PDC MBN configuration identifier.
pub const MAX_MBN_CONFIG_ID_LEN: usize = 64;

/// Maximum number of DSDS subscriptions for MBN configuration selection.
pub const MAX_MBN_SUBS: usize = 2;

/// Ghidra-verified UIM physical card state matching QCRIL `RIL_CardState`.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CardState {
    Absent = 0,
    Present = 1,
    Error = 2,
    Restricted = 3,
}

impl CardState {
    /// Converts a raw QCRIL/QMI `u32` card state value into a `CardState`.
    pub const fn from_u32(val: u32) -> Option<Self> {
        match val {
            0 => Some(Self::Absent),
            1 => Some(Self::Present),
            2 => Some(Self::Error),
            3 => Some(Self::Restricted),
            _ => None,
        }
    }
}

/// Per-slot SIM status snapshot for DSDS slot management.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SimSlotStatus {
    pub slot_id: u8,
    pub card_state: CardState,
    pub pin_retries: u8,
    pub puk_retries: u8,
    pub iccid: [u8; MAX_ICCID_LEN],
    pub iccid_len: u8,
}

impl SimSlotStatus {
    /// Creates a default `Absent` slot status for `slot_id`.
    pub const fn new(slot_id: u8) -> Self {
        Self {
            slot_id,
            card_state: CardState::Absent,
            pin_retries: 0,
            puk_retries: 0,
            iccid: [0u8; MAX_ICCID_LEN],
            iccid_len: 0,
        }
    }

    /// Returns the valid ICCID byte slice, clamped to `MAX_ICCID_LEN`.
    pub fn iccid_bytes(&self) -> &[u8] {
        let len = usize::from(self.iccid_len).min(MAX_ICCID_LEN);
        &self.iccid[..len]
    }
}

/// Operation kind for queued UIM requests.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UimRequestKind {
    TransmitApdu = 0,
    VerifyPin = 1,
    UnblockPin = 2,
    ChangePin = 3,
    ReadTransparent = 4,
    GetCardStatus = 5,
}

/// A bounded UIM APDU or PIN management request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UimRequest {
    pub token: u32,
    pub slot_id: u8,
    pub kind: UimRequestKind,
    pub payload: [u8; MAX_APDU_LEN],
    pub payload_len: usize,
}

impl UimRequest {
    /// Constructs a validated `UimRequest` for a DSDS slot (`0..MAX_SIM_SLOTS`).
    ///
    /// Returns `None` if `slot_id` is out of range or `data` exceeds `MAX_APDU_LEN`.
    pub fn new(token: u32, slot_id: u8, kind: UimRequestKind, data: &[u8]) -> Option<Self> {
        if usize::from(slot_id) >= MAX_SIM_SLOTS || data.len() > MAX_APDU_LEN {
            return None;
        }
        let mut payload = [0u8; MAX_APDU_LEN];
        payload[..data.len()].copy_from_slice(data);
        Some(Self {
            token,
            slot_id,
            kind,
            payload,
            payload_len: data.len(),
        })
    }

    /// Returns the active payload slice of this request.
    pub fn payload_bytes(&self) -> &[u8] {
        let len = self.payload_len.min(MAX_APDU_LEN);
        &self.payload[..len]
    }
}

/// Core UIM state engine managing up to 2 DSDS SIM slots and a bounded FIFO
/// queue of APDU/PIN requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UimEngine {
    slots: [SimSlotStatus; MAX_SIM_SLOTS],
    queue: [Option<UimRequest>; MAX_UIM_QUEUE_LEN],
    head: usize,
    tail: usize,
    len: usize,
}

impl UimEngine {
    /// Creates a new `UimEngine` with both DSDS slots initialized to `CardState::Absent`
    /// and an empty request queue.
    pub const fn new() -> Self {
        Self {
            slots: [SimSlotStatus::new(0), SimSlotStatus::new(1)],
            queue: [None; MAX_UIM_QUEUE_LEN],
            head: 0,
            tail: 0,
            len: 0,
        }
    }

    /// Enqueues a UIM APDU/PIN request onto the bounded FIFO queue.
    ///
    /// Returns `false` if the queue is full, `req.slot_id` is out of range, or
    /// `req.payload_len > MAX_APDU_LEN`.
    pub fn enqueue_request(&mut self, req: UimRequest) -> bool {
        if self.len >= MAX_UIM_QUEUE_LEN
            || usize::from(req.slot_id) >= MAX_SIM_SLOTS
            || req.payload_len > MAX_APDU_LEN
        {
            return false;
        }
        self.queue[self.tail] = Some(req);
        self.tail = (self.tail + 1) % MAX_UIM_QUEUE_LEN;
        self.len += 1;
        true
    }

    /// Dequeues the oldest pending UIM request in FIFO order.
    pub fn dequeue_request(&mut self) -> Option<UimRequest> {
        if self.len == 0 {
            return None;
        }
        let req = self.queue[self.head].take();
        self.head = (self.head + 1) % MAX_UIM_QUEUE_LEN;
        self.len -= 1;
        req
    }

    /// Updates the cached `SimSlotStatus` for a valid DSDS slot (`0` or `1`).
    ///
    /// Returns `false` if `status.slot_id >= MAX_SIM_SLOTS` or
    /// `status.iccid_len > MAX_ICCID_LEN`.
    pub fn update_slot_status(&mut self, status: SimSlotStatus) -> bool {
        let idx = usize::from(status.slot_id);
        if idx >= MAX_SIM_SLOTS || usize::from(status.iccid_len) > MAX_ICCID_LEN {
            return false;
        }
        self.slots[idx] = status;
        true
    }

    /// Returns the status for `slot_id`, or `None` if `slot_id >= MAX_SIM_SLOTS`.
    pub fn slot_status(&self, slot_id: u8) -> Option<&SimSlotStatus> {
        self.slots.get(usize::from(slot_id))
    }

    /// Returns the number of slots currently in `CardState::Present`.
    pub fn active_slot_count(&self) -> usize {
        let mut count = 0;
        let mut i = 0;
        while i < MAX_SIM_SLOTS {
            if matches!(self.slots[i].card_state, CardState::Present) {
                count += 1;
            }
            i += 1;
        }
        count
    }

    /// Returns the number of queued UIM requests.
    pub const fn queue_len(&self) -> usize {
        self.len
    }

    /// Returns `true` if the request queue is empty.
    pub const fn is_queue_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns `true` if the request queue has reached `MAX_UIM_QUEUE_LEN`.
    pub const fn is_queue_full(&self) -> bool {
        self.len >= MAX_UIM_QUEUE_LEN
    }
}

impl Default for UimEngine {
    fn default() -> Self {
        Self::new()
    }
}

/// High-level QCRIL `UimModule` wrapper bound to a modem `instance_id`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UimModule {
    instance_id: i32,
    initialized: bool,
    engine: UimEngine,
}

impl UimModule {
    /// Creates an uninitialized `UimModule` for `instance_id`.
    pub const fn new(instance_id: i32) -> Self {
        Self {
            instance_id,
            initialized: false,
            engine: UimEngine::new(),
        }
    }

    /// Initializes the UIM module.
    pub fn init(&mut self) {
        self.initialized = true;
    }

    /// Returns `true` if `init()` has completed.
    pub const fn is_initialized(&self) -> bool {
        self.initialized
    }

    /// Returns the QCRIL instance identifier for this module.
    pub const fn instance_id(&self) -> i32 {
        self.instance_id
    }

    /// Immutable reference to the underlying `UimEngine`.
    pub const fn engine(&self) -> &UimEngine {
        &self.engine
    }

    /// Mutable reference to the underlying `UimEngine`.
    pub fn engine_mut(&mut self) -> &mut UimEngine {
        &mut self.engine
    }
}

/// Session state for proactive SIM Application Toolkit (STK/CAT) commands.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StkSessionState {
    Idle = 0,
    AwaitingTerminalResponse = 1,
}

/// Completed STK Terminal Response record emitted when a proactive command finishes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TerminalResponse {
    pub cmd_type: u8,
    pub command_details_ref: u8,
    pub result_code: u8,
}

/// Core GSTK (Generic SIM Toolkit) engine tracking proactive STK command sessions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GstkEngine {
    pub pending_cmd_type: u8,
    pub command_details_ref: u8,
    session_state: StkSessionState,
    last_terminal_response: Option<TerminalResponse>,
    completed_sessions: u32,
}

impl GstkEngine {
    /// Creates a new idle `GstkEngine`.
    pub const fn new() -> Self {
        Self {
            pending_cmd_type: 0,
            command_details_ref: 0,
            session_state: StkSessionState::Idle,
            last_terminal_response: None,
            completed_sessions: 0,
        }
    }

    /// Begins tracking an incoming proactive STK command from the UICC.
    ///
    /// Rejects `cmd_type == 0` (invalid CAT command type) or overlapping proactive
    /// commands while another command is awaiting a terminal response.
    pub fn handle_proactive_cmd(&mut self, cmd_type: u8, command_details_ref: u8) -> bool {
        if cmd_type == 0 || !matches!(self.session_state, StkSessionState::Idle) {
            return false;
        }
        self.pending_cmd_type = cmd_type;
        self.command_details_ref = command_details_ref;
        self.session_state = StkSessionState::AwaitingTerminalResponse;
        true
    }

    /// Completes the active proactive STK session with a Terminal Response.
    ///
    /// Returns `None` if no proactive command is pending or if `command_details_ref`
    /// does not match the active command's `command_details_ref`.
    pub fn send_terminal_response(
        &mut self,
        command_details_ref: u8,
        result_code: u8,
    ) -> Option<TerminalResponse> {
        if !matches!(self.session_state, StkSessionState::AwaitingTerminalResponse)
            || command_details_ref != self.command_details_ref
        {
            return None;
        }
        let response = TerminalResponse {
            cmd_type: self.pending_cmd_type,
            command_details_ref,
            result_code,
        };
        self.pending_cmd_type = 0;
        self.command_details_ref = 0;
        self.session_state = StkSessionState::Idle;
        self.last_terminal_response = Some(response);
        self.completed_sessions = self.completed_sessions.saturating_add(1);
        Some(response)
    }

    /// Returns the current STK session state.
    pub const fn session_state(&self) -> StkSessionState {
        self.session_state
    }

    /// Returns `true` if a proactive STK command is currently awaiting a response.
    pub const fn has_pending_command(&self) -> bool {
        matches!(self.session_state, StkSessionState::AwaitingTerminalResponse)
    }

    /// Returns the most recently emitted `TerminalResponse`, if any.
    pub const fn last_terminal_response(&self) -> Option<TerminalResponse> {
        self.last_terminal_response
    }

    /// Returns the total count of completed STK proactive command sessions.
    pub const fn completed_sessions(&self) -> u32 {
        self.completed_sessions
    }

    /// Aborts any active proactive command session and returns the engine to `Idle`
    /// (e.g. on SIM removal or modem SSR).
    pub fn reset_session(&mut self) {
        self.pending_cmd_type = 0;
        self.command_details_ref = 0;
        self.session_state = StkSessionState::Idle;
    }
}

impl Default for GstkEngine {
    fn default() -> Self {
        Self::new()
    }
}

/// High-level QCRIL `GstkModule` wrapper bound to a modem `instance_id`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GstkModule {
    instance_id: i32,
    initialized: bool,
    engine: GstkEngine,
}

impl GstkModule {
    /// Creates an uninitialized `GstkModule` for `instance_id`.
    pub const fn new(instance_id: i32) -> Self {
        Self {
            instance_id,
            initialized: false,
            engine: GstkEngine::new(),
        }
    }

    /// Initializes the GSTK module.
    pub fn init(&mut self) {
        self.initialized = true;
    }

    /// Returns `true` if `init()` has completed.
    pub const fn is_initialized(&self) -> bool {
        self.initialized
    }

    /// Returns the QCRIL instance identifier for this module.
    pub const fn instance_id(&self) -> i32 {
        self.instance_id
    }

    /// Immutable reference to the underlying `GstkEngine`.
    pub const fn engine(&self) -> &GstkEngine {
        &self.engine
    }

    /// Mutable reference to the underlying `GstkEngine`.
    pub fn engine_mut(&mut self) -> &mut GstkEngine {
        &mut self.engine
    }
}

/// Selected MBN configuration stored per DSDS subscription.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SelectedMbnConfig {
    pub sub_id: u8,
    pub config_id: [u8; MAX_MBN_CONFIG_ID_LEN],
    pub config_id_len: usize,
}

impl SelectedMbnConfig {
    /// Returns the active MBN configuration ID byte slice.
    pub fn config_id_bytes(&self) -> &[u8] {
        let len = self.config_id_len.min(MAX_MBN_CONFIG_ID_LEN);
        &self.config_id[..len]
    }
}

/// Returns `true` ONLY when `instance_id == 0` (Ghidra-verified QCRIL MBN
/// instance-0-only rule: secondary RILD instances must not drive PDC MBN loads).
pub const fn is_mbn_enabled_for_instance(instance_id: i32) -> bool {
    MbnEngine::is_mbn_enabled_for_instance(instance_id)
}

/// Core MBN (Modem Binary) provisioning engine enforcing the Ghidra-verified:
/// 1. **Instance-0-only guard**: only `instance_id == 0` may become ready or select MBNs.
/// 2. **Two-endpoint PDC + DMS readiness barrier**: both QMI PDC and QMI DMS endpoints
///    must report ready before MBN selection is permitted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MbnEngine {
    instance_id: i32,
    pdc_ready: bool,
    dms_ready: bool,
    active_configs: [Option<SelectedMbnConfig>; MAX_MBN_SUBS],
}

impl MbnEngine {
    /// Creates a new `MbnEngine` for `instance_id` with both PDC and DMS endpoints not ready.
    pub const fn new(instance_id: i32) -> Self {
        Self {
            instance_id,
            pdc_ready: false,
            dms_ready: false,
            active_configs: [None; MAX_MBN_SUBS],
        }
    }

    /// Ghidra-verified instance-0-only guard: returns `true` ONLY when `instance_id == 0`.
    pub const fn is_mbn_enabled_for_instance(instance_id: i32) -> bool {
        instance_id == 0
    }

    /// Signals that the QMI PDC (Persistent Device Configuration) endpoint is ready.
    pub fn on_pdc_ready(&mut self) {
        self.pdc_ready = true;
    }

    /// Signals that the QMI DMS (Device Management Service) endpoint is ready.
    pub fn on_dms_ready(&mut self) {
        self.dms_ready = true;
    }

    /// Signals that the QMI PDC endpoint went down (e.g. modem SSR), lowering the barrier
    /// and clearing stale active MBN config state.
    pub fn on_pdc_down(&mut self) {
        self.pdc_ready = false;
        self.active_configs = [None; MAX_MBN_SUBS];
    }

    /// Signals that the QMI DMS endpoint went down (e.g. modem SSR), lowering the barrier.
    pub fn on_dms_down(&mut self) {
        self.dms_ready = false;
    }

    /// Returns `true` iff both `pdc_ready && dms_ready && instance_id == 0`.
    pub const fn is_ready(&self) -> bool {
        self.pdc_ready && self.dms_ready && Self::is_mbn_enabled_for_instance(self.instance_id)
    }

    /// Returns whether the QMI PDC endpoint is currently ready.
    pub const fn is_pdc_ready(&self) -> bool {
        self.pdc_ready
    }

    /// Returns whether the QMI DMS endpoint is currently ready.
    pub const fn is_dms_ready(&self) -> bool {
        self.dms_ready
    }

    /// Returns the QCRIL instance identifier bound to this engine.
    pub const fn instance_id(&self) -> i32 {
        self.instance_id
    }

    /// Selects an MBN configuration for subscription `sub_id`.
    ///
    /// Fails (`false`) if:
    /// - `!self.is_ready()` (PDC+DMS barrier not satisfied or `instance_id != 0`)
    /// - `sub_id >= MAX_MBN_SUBS`
    /// - `config_id` is empty or exceeds `MAX_MBN_CONFIG_ID_LEN`
    pub fn select_mbn_config(&mut self, sub_id: u8, config_id: &[u8]) -> bool {
        if !self.is_ready() {
            return false;
        }
        let idx = usize::from(sub_id);
        if idx >= MAX_MBN_SUBS || config_id.is_empty() || config_id.len() > MAX_MBN_CONFIG_ID_LEN {
            return false;
        }
        let mut buf = [0u8; MAX_MBN_CONFIG_ID_LEN];
        buf[..config_id.len()].copy_from_slice(config_id);
        self.active_configs[idx] = Some(SelectedMbnConfig {
            sub_id,
            config_id: buf,
            config_id_len: config_id.len(),
        });
        true
    }

    /// Returns the currently selected MBN configuration for `sub_id`, if any.
    pub fn active_config(&self, sub_id: u8) -> Option<&SelectedMbnConfig> {
        self.active_configs
            .get(usize::from(sub_id))
            .and_then(|cfg| cfg.as_ref())
    }
}

/// High-level QCRIL `MbnModule` wrapper enforcing the instance-0-only rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MbnModule {
    initialized: bool,
    engine: MbnEngine,
}

impl MbnModule {
    /// Creates an uninitialized `MbnModule` for `instance_id`.
    pub const fn new(instance_id: i32) -> Self {
        Self {
            initialized: false,
            engine: MbnEngine::new(instance_id),
        }
    }

    /// Initializes the MBN module only if enabled for this instance (`instance_id == 0`).
    ///
    /// Returns `true` if initialized (instance 0), `false` if disabled for this instance.
    pub fn init(&mut self) -> bool {
        if !MbnEngine::is_mbn_enabled_for_instance(self.engine.instance_id()) {
            return false;
        }
        self.initialized = true;
        true
    }

    /// Returns `true` if MBN is enabled for this module's instance (`instance_id == 0`).
    pub const fn is_enabled(&self) -> bool {
        MbnEngine::is_mbn_enabled_for_instance(self.engine.instance_id())
    }

    /// Returns `true` if `init()` succeeded.
    pub const fn is_initialized(&self) -> bool {
        self.initialized
    }

    /// Returns the QCRIL instance identifier for this module.
    pub const fn instance_id(&self) -> i32 {
        self.engine.instance_id()
    }

    /// Immutable reference to the underlying `MbnEngine`.
    pub const fn engine(&self) -> &MbnEngine {
        &self.engine
    }

    /// Mutable reference to the underlying `MbnEngine`.
    pub fn engine_mut(&mut self) -> &mut MbnEngine {
        &mut self.engine
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn card_state_repr_and_conversion() {
        assert_eq!(CardState::Absent as u32, 0);
        assert_eq!(CardState::Present as u32, 1);
        assert_eq!(CardState::Error as u32, 2);
        assert_eq!(CardState::Restricted as u32, 3);

        assert_eq!(CardState::from_u32(0), Some(CardState::Absent));
        assert_eq!(CardState::from_u32(1), Some(CardState::Present));
        assert_eq!(CardState::from_u32(2), Some(CardState::Error));
        assert_eq!(CardState::from_u32(3), Some(CardState::Restricted));
        assert_eq!(CardState::from_u32(4), None);
    }

    #[test]
    fn uim_dsds_slot_status_updates() {
        let mut engine = UimEngine::new();
        assert_eq!(engine.active_slot_count(), 0);
        assert_eq!(engine.slot_status(0).unwrap().card_state, CardState::Absent);
        assert_eq!(engine.slot_status(1).unwrap().card_state, CardState::Absent);
        assert!(engine.slot_status(2).is_none());

        let mut iccid0 = [0u8; MAX_ICCID_LEN];
        let raw0 = b"8962101234567890123F";
        iccid0.copy_from_slice(raw0);
        let slot0 = SimSlotStatus {
            slot_id: 0,
            card_state: CardState::Present,
            pin_retries: 3,
            puk_retries: 10,
            iccid: iccid0,
            iccid_len: 20,
        };
        assert!(engine.update_slot_status(slot0));
        assert_eq!(engine.active_slot_count(), 1);
        assert_eq!(engine.slot_status(0).unwrap().iccid_bytes(), raw0);

        let mut iccid1 = [0u8; MAX_ICCID_LEN];
        let raw1 = b"896201000011223344";
        iccid1[..raw1.len()].copy_from_slice(raw1);
        let slot1 = SimSlotStatus {
            slot_id: 1,
            card_state: CardState::Present,
            pin_retries: 2,
            puk_retries: 10,
            iccid: iccid1,
            iccid_len: raw1.len() as u8,
        };
        assert!(engine.update_slot_status(slot1));
        assert_eq!(engine.active_slot_count(), 2);
        assert_eq!(engine.slot_status(1).unwrap().iccid_bytes(), raw1);
        assert_eq!(engine.slot_status(1).unwrap().pin_retries, 2);

        // Invalid slot_id (>= 2) must be rejected.
        let invalid_slot = SimSlotStatus::new(2);
        assert!(!engine.update_slot_status(invalid_slot));

        // Invalid iccid_len (> 20) must be rejected.
        let bad_iccid = SimSlotStatus {
            slot_id: 0,
            card_state: CardState::Present,
            pin_retries: 3,
            puk_retries: 10,
            iccid: [0u8; MAX_ICCID_LEN],
            iccid_len: 21,
        };
        assert!(!engine.update_slot_status(bad_iccid));
    }

    #[test]
    fn uim_bounded_request_queue_fifo_and_wraparound() {
        let mut engine = UimEngine::new();
        assert!(engine.is_queue_empty());
        assert!(!engine.is_queue_full());
        assert!(engine.dequeue_request().is_none());

        // Oversized APDU or invalid slot must fail construction.
        let oversized = [0xAAu8; MAX_APDU_LEN + 1];
        assert!(UimRequest::new(1, 0, UimRequestKind::TransmitApdu, &oversized).is_none());
        assert!(UimRequest::new(1, 2, UimRequestKind::VerifyPin, b"1234").is_none());

        // Fill the bounded queue to capacity.
        for i in 0..MAX_UIM_QUEUE_LEN {
            let slot = (i % MAX_SIM_SLOTS) as u8;
            let req = UimRequest::new(
                100 + i as u32,
                slot,
                UimRequestKind::TransmitApdu,
                &[0x00, 0xA4, 0x04, 0x00, i as u8],
            )
            .unwrap();
            assert!(engine.enqueue_request(req));
        }
        assert!(engine.is_queue_full());
        assert_eq!(engine.queue_len(), MAX_UIM_QUEUE_LEN);

        // Queue is full; additional request must be rejected.
        let overflow = UimRequest::new(999, 0, UimRequestKind::VerifyPin, b"0000").unwrap();
        assert!(!engine.enqueue_request(overflow));

        // Drain half and enqueue again to exercise ring-buffer wraparound.
        for i in 0..(MAX_UIM_QUEUE_LEN / 2) {
            let req = engine.dequeue_request().unwrap();
            assert_eq!(req.token, 100 + i as u32);
            assert_eq!(req.payload_bytes(), &[0x00, 0xA4, 0x04, 0x00, i as u8]);
        }
        assert_eq!(engine.queue_len(), MAX_UIM_QUEUE_LEN / 2);

        for i in 0..(MAX_UIM_QUEUE_LEN / 2) {
            let req = UimRequest::new(200 + i as u32, 1, UimRequestKind::VerifyPin, b"1234").unwrap();
            assert!(engine.enqueue_request(req));
        }
        assert!(engine.is_queue_full());

        // Verify strict FIFO order across wrapped elements.
        for i in (MAX_UIM_QUEUE_LEN / 2)..MAX_UIM_QUEUE_LEN {
            assert_eq!(engine.dequeue_request().unwrap().token, 100 + i as u32);
        }
        for i in 0..(MAX_UIM_QUEUE_LEN / 2) {
            let req = engine.dequeue_request().unwrap();
            assert_eq!(req.token, 200 + i as u32);
            assert_eq!(req.kind, UimRequestKind::VerifyPin);
            assert_eq!(req.payload_bytes(), b"1234");
        }
        assert!(engine.is_queue_empty());
        assert!(engine.dequeue_request().is_none());
    }

    #[test]
    fn gstk_proactive_command_and_terminal_response_lifecycle() {
        let mut gstk = GstkEngine::new();
        assert_eq!(gstk.session_state(), StkSessionState::Idle);
        assert!(!gstk.has_pending_command());
        assert_eq!(gstk.pending_cmd_type, 0);
        assert_eq!(gstk.command_details_ref, 0);
        assert_eq!(gstk.completed_sessions(), 0);

        // Sending terminal response while idle must fail.
        assert!(gstk.send_terminal_response(1, 0x00).is_none());

        // Command type 0 is invalid and must be rejected.
        assert!(!gstk.handle_proactive_cmd(0x00, 1));
        assert!(!gstk.has_pending_command());

        // Accept DISPLAY TEXT (0x21) with command_details_ref = 7.
        assert!(gstk.handle_proactive_cmd(0x21, 7));
        assert!(gstk.has_pending_command());
        assert_eq!(gstk.session_state(), StkSessionState::AwaitingTerminalResponse);
        assert_eq!(gstk.pending_cmd_type, 0x21);
        assert_eq!(gstk.command_details_ref, 7);

        // Overlapping proactive command while session is active must be rejected.
        assert!(!gstk.handle_proactive_cmd(0x25, 8));
        assert_eq!(gstk.pending_cmd_type, 0x21);
        assert_eq!(gstk.command_details_ref, 7);

        // Mismatched command_details_ref must fail without clearing pending state.
        assert!(gstk.send_terminal_response(8, 0x00).is_none());
        assert!(gstk.has_pending_command());

        // Matching terminal response completes the session and returns to Idle.
        let resp = gstk.send_terminal_response(7, 0x00).unwrap();
        assert_eq!(
            resp,
            TerminalResponse {
                cmd_type: 0x21,
                command_details_ref: 7,
                result_code: 0x00,
            }
        );
        assert_eq!(gstk.session_state(), StkSessionState::Idle);
        assert!(!gstk.has_pending_command());
        assert_eq!(gstk.pending_cmd_type, 0);
        assert_eq!(gstk.command_details_ref, 0);
        assert_eq!(gstk.last_terminal_response(), Some(resp));
        assert_eq!(gstk.completed_sessions(), 1);

        // Next proactive command (SET UP MENU = 0x25) works cleanly, and reset_session clears it.
        assert!(gstk.handle_proactive_cmd(0x25, 9));
        assert!(gstk.has_pending_command());
        gstk.reset_session();
        assert_eq!(gstk.session_state(), StkSessionState::Idle);
        assert_eq!(gstk.pending_cmd_type, 0);
        assert_eq!(gstk.command_details_ref, 0);
    }

    #[test]
    fn mbn_instance_0_only_guard() {
        assert!(MbnEngine::is_mbn_enabled_for_instance(0));
        assert!(is_mbn_enabled_for_instance(0));

        for invalid_instance in [-2, -1, 1, 2, 99] {
            assert!(!MbnEngine::is_mbn_enabled_for_instance(invalid_instance));
            assert!(!is_mbn_enabled_for_instance(invalid_instance));

            let mut engine = MbnEngine::new(invalid_instance);
            engine.on_pdc_ready();
            engine.on_dms_ready();
            assert!(engine.is_pdc_ready());
            assert!(engine.is_dms_ready());
            // Must NEVER become ready on non-zero instances even when both endpoints are up.
            assert!(!engine.is_ready());
            assert!(!engine.select_mbn_config(0, b"ROW_Commercial_ID"));
            assert!(engine.active_config(0).is_none());
        }
    }

    #[test]
    fn mbn_two_endpoint_pdc_dms_readiness_barrier() {
        // Order 1: PDC ready first, then DMS ready.
        let mut engine = MbnEngine::new(0);
        assert!(!engine.is_ready());
        assert!(!engine.select_mbn_config(0, b"TELKOMSEL_ID_V1"));

        engine.on_pdc_ready();
        assert!(engine.is_pdc_ready());
        assert!(!engine.is_dms_ready());
        assert!(!engine.is_ready());
        assert!(!engine.select_mbn_config(0, b"TELKOMSEL_ID_V1"));

        engine.on_dms_ready();
        assert!(engine.is_dms_ready());
        assert!(engine.is_ready());

        // Selection succeeds for both DSDS subscriptions once barrier is satisfied.
        assert!(engine.select_mbn_config(0, b"TELKOMSEL_ID_V1"));
        assert!(engine.select_mbn_config(1, b"INDOSAT_ID_V1"));
        assert_eq!(
            engine.active_config(0).unwrap().config_id_bytes(),
            b"TELKOMSEL_ID_V1"
        );
        assert_eq!(
            engine.active_config(1).unwrap().config_id_bytes(),
            b"INDOSAT_ID_V1"
        );

        // Invalid sub_id, empty config_id, and oversized config_id are rejected.
        assert!(!engine.select_mbn_config(2, b"BAD_SUB"));
        assert!(!engine.select_mbn_config(0, b""));
        let too_long = [0x42u8; MAX_MBN_CONFIG_ID_LEN + 1];
        assert!(!engine.select_mbn_config(0, &too_long));

        // Endpoint drop (e.g. modem SSR) lowers the readiness barrier again.
        engine.on_pdc_down();
        assert!(!engine.is_ready());
        assert!(!engine.select_mbn_config(0, b"NEW_CFG"));
        engine.on_pdc_ready();
        assert!(engine.is_ready());
        engine.on_dms_down();
        assert!(!engine.is_ready());
        assert!(!engine.select_mbn_config(0, b"NEW_CFG"));

        // Order 2: DMS ready first, then PDC ready.
        let mut engine_rev = MbnEngine::new(0);
        engine_rev.on_dms_ready();
        assert!(!engine_rev.is_ready());
        assert!(!engine_rev.select_mbn_config(0, b"ROW_Commercial"));
        engine_rev.on_pdc_ready();
        assert!(engine_rev.is_ready());
        assert!(engine_rev.select_mbn_config(0, b"ROW_Commercial"));
    }

    #[test]
    fn module_wrappers_lifecycle() {
        let mut uim_mod = UimModule::new(0);
        assert!(!uim_mod.is_initialized());
        assert_eq!(uim_mod.instance_id(), 0);
        uim_mod.init();
        assert!(uim_mod.is_initialized());
        assert!(uim_mod.engine().is_queue_empty());

        let mut gstk_mod = GstkModule::new(1);
        assert!(!gstk_mod.is_initialized());
        assert_eq!(gstk_mod.instance_id(), 1);
        gstk_mod.init();
        assert!(gstk_mod.is_initialized());
        assert!(gstk_mod.engine_mut().handle_proactive_cmd(0x21, 3));
        assert!(gstk_mod.engine().has_pending_command());

        let mut mbn_mod0 = MbnModule::new(0);
        assert!(mbn_mod0.is_enabled());
        assert!(mbn_mod0.init());
        assert!(mbn_mod0.is_initialized());
        mbn_mod0.engine_mut().on_pdc_ready();
        mbn_mod0.engine_mut().on_dms_ready();
        assert!(mbn_mod0.engine().is_ready());

        let mut mbn_mod1 = MbnModule::new(1);
        assert!(!mbn_mod1.is_enabled());
        assert!(!mbn_mod1.init());
        assert!(!mbn_mod1.is_initialized());
        mbn_mod1.engine_mut().on_pdc_ready();
        mbn_mod1.engine_mut().on_dms_ready();
        assert!(!mbn_mod1.engine().is_ready());
    }
}
