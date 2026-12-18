//! Ghidra-verified QCRIL-NR NAS (126-msg domain) and DMS (13-msg domain) modules.
//!
//! Pure `#![no_std]` + `alloc` implementation of Qualcomm QMI NAS/DMS message
//! definitions, serving/neighbor cell info (V1.2+), signal strength reporting
//! criteria with dB/time hysteresis, and DMS operating-mode state management.

use alloc::string::String;
use alloc::vec::Vec;

// ============================================================================
// QMI Service & Module Domain Constants (Ghidra-verified QCRIL-NR)
// ============================================================================

/// QMI DMS (Device Management Service) service ID.
pub const QMI_SERVICE_DMS: u8 = 0x02;
/// QMI NAS (Network Access Service) service ID.
pub const QMI_SERVICE_NAS: u8 = 0x03;

/// Number of registered QCRIL-NR message handlers in `NasModule`.
pub const NAS_MODULE_MSG_DOMAIN_SIZE: usize = 126;
/// Number of registered QCRIL-NR message handlers in `DmsModule`.
pub const DMS_MODULE_MSG_DOMAIN_SIZE: usize = 13;

// ============================================================================
// QMI NAS Message IDs
// ============================================================================

pub const QMI_NAS_NETWORK_SCAN_REQ: u16 = 0x0021;
pub const QMI_NAS_GET_SERVING_SYSTEM_REQ: u16 = 0x0024;
pub const QMI_NAS_SET_SYSTEM_SELECTION_PREFERENCE_REQ: u16 = 0x0033;
pub const QMI_NAS_GET_SYSTEM_SELECTION_PREFERENCE_REQ: u16 = 0x0034;
pub const QMI_NAS_GET_OPERATOR_NAME_DATA_REQ: u16 = 0x0039;
pub const QMI_NAS_GET_CELL_LOCATION_INFO_REQ: u16 = 0x0043;
pub const QMI_NAS_GET_PLMN_NAME_REQ: u16 = 0x0044;
pub const QMI_NAS_GET_SYS_INFO_REQ: u16 = 0x004d;
pub const QMI_NAS_GET_SIG_INFO_REQ: u16 = 0x004f;
pub const QMI_NAS_CONFIG_SIG_INFO2_REQ: u16 = 0x0067;
pub const QMI_NAS_GET_5G_SIGNAL_STRENGTH_IND: u16 = 0x008b;

/// Canonical list of core QMI NAS message IDs handled by `NasModule`.
pub const CORE_NAS_QMI_MESSAGES: &[u16] = &[
    QMI_NAS_NETWORK_SCAN_REQ,
    QMI_NAS_GET_SERVING_SYSTEM_REQ,
    QMI_NAS_SET_SYSTEM_SELECTION_PREFERENCE_REQ,
    QMI_NAS_GET_SYSTEM_SELECTION_PREFERENCE_REQ,
    QMI_NAS_GET_OPERATOR_NAME_DATA_REQ,
    QMI_NAS_GET_CELL_LOCATION_INFO_REQ,
    QMI_NAS_GET_PLMN_NAME_REQ,
    QMI_NAS_GET_SYS_INFO_REQ,
    QMI_NAS_GET_SIG_INFO_REQ,
    QMI_NAS_CONFIG_SIG_INFO2_REQ,
    QMI_NAS_GET_5G_SIGNAL_STRENGTH_IND,
];

// ============================================================================
// QMI DMS Message IDs
// ============================================================================

pub const QMI_DMS_GET_DEVICE_MFR_REQ: u16 = 0x0021;
pub const QMI_DMS_GET_DEVICE_MODEL_ID_REQ: u16 = 0x0022;
pub const QMI_DMS_GET_DEVICE_REV_ID_REQ: u16 = 0x0023;
pub const QMI_DMS_GET_DEVICE_SERIAL_NUMBERS_REQ: u16 = 0x0025;
pub const QMI_DMS_GET_OPERATING_MODE_REQ: u16 = 0x002d;
pub const QMI_DMS_SET_OPERATING_MODE_REQ: u16 = 0x002e;
pub const QMI_DMS_GET_TIME_REQ: u16 = 0x002f;
pub const QMI_DMS_GET_SW_VERSION_REQ: u16 = 0x0051;

/// Canonical list of core QMI DMS message IDs handled by `DmsModule`.
pub const CORE_DMS_QMI_MESSAGES: &[u16] = &[
    QMI_DMS_GET_DEVICE_MFR_REQ,
    QMI_DMS_GET_DEVICE_MODEL_ID_REQ,
    QMI_DMS_GET_DEVICE_REV_ID_REQ,
    QMI_DMS_GET_DEVICE_SERIAL_NUMBERS_REQ,
    QMI_DMS_GET_OPERATING_MODE_REQ,
    QMI_DMS_SET_OPERATING_MODE_REQ,
    QMI_DMS_GET_TIME_REQ,
    QMI_DMS_GET_SW_VERSION_REQ,
];

/// Standard QMI DMS operating-mode TLV tag (`0x01`).
pub const QMI_DMS_TLV_OPERATING_MODE: u8 = 0x01;

// ============================================================================
// Core Data Types
// ============================================================================

/// Radio Access Technology (RAT) cell type matching Android RIL `CellInfoType`.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CellInfoType {
    Gsm = 1,
    Cdma = 2,
    Lte = 3,
    Wcdma = 4,
    Tdscdma = 5,
    Nr = 6,
}

impl CellInfoType {
    /// Convert a raw `u32` value into a `CellInfoType`.
    pub const fn from_u32(value: u32) -> Option<Self> {
        match value {
            1 => Some(Self::Gsm),
            2 => Some(Self::Cdma),
            3 => Some(Self::Lte),
            4 => Some(Self::Wcdma),
            5 => Some(Self::Tdscdma),
            6 => Some(Self::Nr),
            _ => None,
        }
    }

    /// Return the wire representation of this cell type.
    pub const fn as_u32(self) -> u32 {
        self as u32
    }
}

/// Serving or neighbor cell information (RIL V1.2 / V1.4+ unified representation).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CellInfoV12 {
    pub cell_type: CellInfoType,
    pub registered: bool,
    pub mcc: u16,
    pub mnc: u16,
    pub ci: u64,
    pub pci: i32,
    pub tac: i32,
    pub earfcn_or_nrarfcn: i32,
    pub rsrp_dbm: i32,
    pub rsrq_db: i32,
    pub sinr_db: i32,
}

/// Signal strength reporting criteria (RIL `SignalThresholdInfo` / QMI `CONFIG_SIG_INFO2`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignalReportingCriteria {
    pub ran: u32,
    pub hysteresis_ms: i32,
    pub hysteresis_db: i32,
    pub thresholds_dbm: Vec<i32>,
    pub enabled: bool,
}

/// QMI DMS modem operating mode (`dms_operating_mode_enum_v01`).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DmsOperatingMode {
    Online = 0,
    LowPower = 1,
    FactoryTest = 2,
    Offline = 3,
    Resetting = 4,
    ShuttingDown = 5,
    PersistentLowPower = 6,
}

impl DmsOperatingMode {
    /// Parse a QMI DMS operating mode byte.
    pub const fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::Online),
            1 => Some(Self::LowPower),
            2 => Some(Self::FactoryTest),
            3 => Some(Self::Offline),
            4 => Some(Self::Resetting),
            5 => Some(Self::ShuttingDown),
            6 => Some(Self::PersistentLowPower),
            _ => None,
        }
    }

    /// Return the QMI wire byte for this operating mode.
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Returns `true` when cellular RF is active (`Online` or `FactoryTest`).
    pub const fn is_radio_on(self) -> bool {
        matches!(self, Self::Online | Self::FactoryTest)
    }
}

/// Cellular registration state matching Android RIL `RegState`.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RegistrationState {
    NotRegistered = 0,
    RegisteredHome = 1,
    Searching = 2,
    Denied = 3,
    Unknown = 4,
    RegisteredRoaming = 5,
}

impl RegistrationState {
    /// Returns `true` if registered on either a home or roaming network.
    pub const fn is_registered(self) -> bool {
        matches!(self, Self::RegisteredHome | Self::RegisteredRoaming)
    }
}

/// Current voice/data registration snapshot from QMI NAS serving/sys info.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistrationInfo {
    pub voice_state: RegistrationState,
    pub data_state: RegistrationState,
    pub rat: CellInfoType,
    pub mcc: u16,
    pub mnc: u16,
    pub tac: i32,
    pub cell_id: u64,
    pub operator_long: String,
    pub operator_short: String,
    pub endc_available: bool,
    pub dcnr_restricted: bool,
}

impl Default for RegistrationInfo {
    fn default() -> Self {
        Self {
            voice_state: RegistrationState::NotRegistered,
            data_state: RegistrationState::NotRegistered,
            rat: CellInfoType::Lte,
            mcc: 0,
            mnc: 0,
            tac: -1,
            cell_id: 0,
            operator_long: String::new(),
            operator_short: String::new(),
            endc_available: false,
            dcnr_restricted: false,
        }
    }
}

/// Device identity metadata populated from QMI DMS queries.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DeviceIdentity {
    pub manufacturer: String,
    pub model_id: String,
    pub revision_id: String,
    pub imei: String,
    pub imei_sv: String,
    pub meid: String,
    pub sw_version: String,
}

/// Timestamped signal measurement sample for stateful delta tracking.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignalSample {
    pub ran: u32,
    pub rsrp_dbm: i32,
    pub rsrq_db: i32,
    pub sinr_db: i32,
    pub timestamp_ms: u64,
}

/// Errors returned by NAS/DMS operations and TLV codecs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NasDmsError {
    InvalidOperatingMode(u8),
    InvalidCellType(u32),
    InvalidHysteresis,
    UnsortedThresholds,
    MalformedTlv,
    UnsupportedMessage(u16),
}

// ============================================================================
// Ghidra-Verified Module Descriptors: NasModule & DmsModule
// ============================================================================

/// QCRIL-NR `NasModule` descriptor covering the 126-message NAS domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NasModule {
    service_id: u8,
    msg_domain_size: usize,
    ready: bool,
}

impl NasModule {
    /// Construct a new `NasModule` for QMI service `0x03` (126-message domain).
    pub const fn new() -> Self {
        Self {
            service_id: QMI_SERVICE_NAS,
            msg_domain_size: NAS_MODULE_MSG_DOMAIN_SIZE,
            ready: false,
        }
    }

    pub const fn service_id(&self) -> u8 {
        self.service_id
    }

    pub const fn msg_domain_size(&self) -> usize {
        self.msg_domain_size
    }

    pub const fn is_ready(&self) -> bool {
        self.ready
    }

    pub fn set_ready(&mut self, ready: bool) {
        self.ready = ready;
    }

    /// Returns `true` if `msg_id` is one of the core QMI NAS messages.
    pub fn handles_core_qmi_msg(&self, msg_id: u16) -> bool {
        CORE_NAS_QMI_MESSAGES.contains(&msg_id)
    }

    /// Encode a lightweight QMI `CONFIG_SIG_INFO2` TLV payload header for a criterion.
    ///
    /// Format: `[ran: u32 LE][hysteresis_db: i32 LE][count: u8][thresholds: i32 LE...]`
    pub fn encode_sig_info2_payload(&self, criteria: &SignalReportingCriteria) -> Vec<u8> {
        let count = criteria.thresholds_dbm.len().min(u8::MAX as usize);
        let mut buf = Vec::with_capacity(9 + count * 4);
        buf.extend_from_slice(&criteria.ran.to_le_bytes());
        buf.extend_from_slice(&criteria.hysteresis_db.to_le_bytes());
        buf.push(count as u8);
        for &t in criteria.thresholds_dbm.iter().take(count) {
            buf.extend_from_slice(&t.to_le_bytes());
        }
        buf
    }
}

impl Default for NasModule {
    fn default() -> Self {
        Self::new()
    }
}

/// QCRIL-NR `DmsModule` descriptor covering the 13-message DMS domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DmsModule {
    service_id: u8,
    msg_domain_size: usize,
    ready: bool,
}

impl DmsModule {
    /// Construct a new `DmsModule` for QMI service `0x02` (13-message domain).
    pub const fn new() -> Self {
        Self {
            service_id: QMI_SERVICE_DMS,
            msg_domain_size: DMS_MODULE_MSG_DOMAIN_SIZE,
            ready: false,
        }
    }

    pub const fn service_id(&self) -> u8 {
        self.service_id
    }

    pub const fn msg_domain_size(&self) -> usize {
        self.msg_domain_size
    }

    pub const fn is_ready(&self) -> bool {
        self.ready
    }

    pub fn set_ready(&mut self, ready: bool) {
        self.ready = ready;
    }

    /// Returns `true` if `msg_id` is one of the core QMI DMS messages.
    pub fn handles_core_qmi_msg(&self, msg_id: u16) -> bool {
        CORE_DMS_QMI_MESSAGES.contains(&msg_id)
    }

    /// Encode a QMI `SET_OPERATING_MODE` TLV (`type=0x01, len=1, val=mode`).
    pub const fn encode_operating_mode_tlv(&self, mode: DmsOperatingMode) -> [u8; 4] {
        [QMI_DMS_TLV_OPERATING_MODE, 0x01, 0x00, mode.as_u8()]
    }

    /// Decode a QMI operating-mode TLV (`type=0x01, len=1, val=mode`) from a payload buffer.
    pub fn decode_operating_mode_tlv(&self, payload: &[u8]) -> Result<DmsOperatingMode, NasDmsError> {
        let mut offset = 0usize;
        while offset + 3 <= payload.len() {
            let tlv_type = payload[offset];
            let tlv_len = u16::from_le_bytes([payload[offset + 1], payload[offset + 2]]) as usize;
            let value_start = offset + 3;
            let value_end = value_start.saturating_add(tlv_len);
            if value_end > payload.len() {
                return Err(NasDmsError::MalformedTlv);
            }
            if tlv_type == QMI_DMS_TLV_OPERATING_MODE {
                if tlv_len != 1 {
                    return Err(NasDmsError::MalformedTlv);
                }
                let raw = payload[value_start];
                return DmsOperatingMode::from_u8(raw)
                    .ok_or(NasDmsError::InvalidOperatingMode(raw));
            }
            offset = value_end;
        }
        Err(NasDmsError::MalformedTlv)
    }
}

impl Default for DmsModule {
    fn default() -> Self {
        Self::new()
    }
}

// ============================================================================
// NasDmsEngine
// ============================================================================

/// Unified NAS + DMS state engine for the Yasvara QCRIL-NR Rust modem stack.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NasDmsEngine {
    operating_mode: DmsOperatingMode,
    registration: RegistrationInfo,
    device_identity: DeviceIdentity,
    cell_info_list: Vec<CellInfoV12>,
    signal_criteria: Vec<SignalReportingCriteria>,
    last_reported_signals: Vec<SignalSample>,
    nas_module: NasModule,
    dms_module: DmsModule,
}

impl NasDmsEngine {
    /// Create a new `NasDmsEngine` initialized in `DmsOperatingMode::LowPower`.
    pub fn new() -> Self {
        Self {
            operating_mode: DmsOperatingMode::LowPower,
            registration: RegistrationInfo::default(),
            device_identity: DeviceIdentity::default(),
            cell_info_list: Vec::new(),
            signal_criteria: Vec::new(),
            last_reported_signals: Vec::new(),
            nas_module: NasModule::new(),
            dms_module: DmsModule::new(),
        }
    }

    /// Access the underlying `NasModule` descriptor.
    pub const fn nas_module(&self) -> &NasModule {
        &self.nas_module
    }

    /// Mutably access the underlying `NasModule` descriptor.
    pub fn nas_module_mut(&mut self) -> &mut NasModule {
        &mut self.nas_module
    }

    /// Access the underlying `DmsModule` descriptor.
    pub const fn dms_module(&self) -> &DmsModule {
        &self.dms_module
    }

    /// Mutably access the underlying `DmsModule` descriptor.
    pub fn dms_module_mut(&mut self) -> &mut DmsModule {
        &mut self.dms_module
    }

    /// Return the current DMS operating mode.
    pub const fn operating_mode(&self) -> DmsOperatingMode {
        self.operating_mode
    }

    /// Update the DMS operating mode.
    ///
    /// Transitioning to a radio-off state clears active registration and
    /// marks any cached cells as unregistered.
    pub fn set_operating_mode(&mut self, mode: DmsOperatingMode) {
        self.operating_mode = mode;
        if !mode.is_radio_on() {
            self.registration.voice_state = RegistrationState::NotRegistered;
            self.registration.data_state = RegistrationState::NotRegistered;
            self.registration.endc_available = false;
            self.last_reported_signals.clear();
            for cell in &mut self.cell_info_list {
                cell.registered = false;
            }
        }
    }

    /// Parse and apply a raw QMI DMS operating mode byte.
    pub fn set_operating_mode_raw(&mut self, raw: u8) -> Result<DmsOperatingMode, NasDmsError> {
        let mode = DmsOperatingMode::from_u8(raw).ok_or(NasDmsError::InvalidOperatingMode(raw))?;
        self.set_operating_mode(mode);
        Ok(mode)
    }

    /// Return the current voice/data registration snapshot.
    pub const fn registration_state(&self) -> &RegistrationInfo {
        &self.registration
    }

    /// Update the voice/data registration snapshot.
    pub fn update_registration(&mut self, info: RegistrationInfo) {
        self.registration = info;
    }

    /// Return the cached DMS device identity.
    pub const fn device_identity(&self) -> &DeviceIdentity {
        &self.device_identity
    }

    /// Update the cached DMS device identity.
    pub fn set_device_identity(&mut self, identity: DeviceIdentity) {
        self.device_identity = identity;
    }

    /// Update the Neighbor/Serving Cell List (NCL) from a QMI NAS cell-location snapshot.
    ///
    /// Deduplicates identical `(cell_type, mcc, mnc, tac, pci, earfcn_or_nrarfcn, ci)` entries
    /// (preserving `registered = true` if either duplicate is a serving cell) and orders
    /// registered serving cells first.
    pub fn update_cell_info_ncl(&mut self, cells: Vec<CellInfoV12>) {
        let mut deduped: Vec<CellInfoV12> = Vec::with_capacity(cells.len());
        for mut cell in cells {
            if let Some(existing) = deduped.iter_mut().find(|c| {
                c.cell_type == cell.cell_type
                    && c.mcc == cell.mcc
                    && c.mnc == cell.mnc
                    && c.tac == cell.tac
                    && c.pci == cell.pci
                    && c.earfcn_or_nrarfcn == cell.earfcn_or_nrarfcn
                    && c.ci == cell.ci
            }) {
                cell.registered = existing.registered || cell.registered;
                *existing = cell;
            } else {
                deduped.push(cell);
            }
        }

        // Partition serving (registered) cells ahead of neighbor cells while preserving order.
        let mut ordered = Vec::with_capacity(deduped.len());
        for cell in deduped.iter().filter(|c| c.registered) {
            ordered.push(cell.clone());
        }
        for cell in deduped.into_iter().filter(|c| !c.registered) {
            ordered.push(cell);
        }
        self.cell_info_list = ordered;
    }

    /// Return the current serving and neighbor cell info list.
    pub fn get_cell_info_list(&self) -> &[CellInfoV12] {
        &self.cell_info_list
    }

    /// Return only the registered serving cells from the current NCL.
    pub fn serving_cells(&self) -> Vec<CellInfoV12> {
        self.cell_info_list
            .iter()
            .filter(|c| c.registered)
            .cloned()
            .collect()
    }

    /// Configure or replace `SignalReportingCriteria` for a specific RAN.
    ///
    /// Validates that `hysteresis_ms >= 0`, `hysteresis_db >= 0`, and that
    /// `thresholds_dbm` is strictly ascending.
    pub fn set_signal_criteria(
        &mut self,
        criteria: SignalReportingCriteria,
    ) -> Result<(), NasDmsError> {
        if criteria.hysteresis_ms < 0 || criteria.hysteresis_db < 0 {
            return Err(NasDmsError::InvalidHysteresis);
        }
        for pair in criteria.thresholds_dbm.windows(2) {
            if pair[0] >= pair[1] {
                return Err(NasDmsError::UnsortedThresholds);
            }
        }

        let ran = criteria.ran;
        if let Some(existing) = self
            .signal_criteria
            .iter_mut()
            .find(|c| c.ran == ran)
        {
            *existing = criteria;
        } else {
            self.signal_criteria.push(criteria);
        }
        self.last_reported_signals.retain(|s| s.ran != ran);
        Ok(())
    }

    /// Look up the configured signal reporting criteria for `ran`.
    pub fn get_signal_criteria(&self, ran: u32) -> Option<&SignalReportingCriteria> {
        self.signal_criteria.iter().find(|c| c.ran == ran)
    }

    /// Determine whether a signal change from `prev_dbm` to `curr_dbm` over `elapsed_ms`
    /// should trigger an unsolicited signal-strength indication under the configured
    /// `SignalReportingCriteria` for `ran`.
    ///
    /// Rules (Android IRadio / QMI `NAS_CONFIG_SIG_INFO2`):
    /// 1. Criteria for `ran` must exist and have `enabled == true`.
    /// 2. If `hysteresis_ms > 0` and `elapsed_ms < hysteresis_ms`, suppress the report.
    /// 3. If `thresholds_dbm` is non-empty, report only when a threshold boundary is crossed
    ///    and `|curr_dbm - prev_dbm| >= hysteresis_db`.
    /// 4. If `thresholds_dbm` is empty, report when `|curr_dbm - prev_dbm| >= hysteresis_db`
    ///    (or `curr_dbm != prev_dbm` when `hysteresis_db == 0`).
    pub fn should_report_signal_delta(
        &self,
        ran: u32,
        prev_dbm: i32,
        curr_dbm: i32,
        elapsed_ms: i32,
    ) -> bool {
        let Some(criteria) = self.get_signal_criteria(ran) else {
            return false;
        };
        if !criteria.enabled {
            return false;
        }
        if criteria.hysteresis_ms > 0 && elapsed_ms < criteria.hysteresis_ms {
            return false;
        }

        let delta = prev_dbm.abs_diff(curr_dbm);
        let min_db = criteria.hysteresis_db.max(0) as u32;

        if criteria.thresholds_dbm.is_empty() {
            if min_db > 0 {
                delta >= min_db
            } else {
                curr_dbm != prev_dbm
            }
        } else {
            let prev_bucket = threshold_bucket(&criteria.thresholds_dbm, prev_dbm);
            let curr_bucket = threshold_bucket(&criteria.thresholds_dbm, curr_dbm);
            prev_bucket != curr_bucket && delta >= min_db
        }
    }

    /// Evaluate and record a new `SignalSample`, returning `true` if an indication
    /// should be emitted to upper RIL layers.
    ///
    /// The very first sample for an enabled RAN is always reported and cached.
    pub fn ingest_signal_sample(&mut self, sample: SignalSample) -> bool {
        let Some(criteria) = self.get_signal_criteria(sample.ran) else {
            return false;
        };
        if !criteria.enabled {
            return false;
        }

        if let Some(idx) = self
            .last_reported_signals
            .iter()
            .position(|s| s.ran == sample.ran)
        {
            let prev = self.last_reported_signals[idx];
            if sample.timestamp_ms < prev.timestamp_ms {
                return false;
            }
            let elapsed_u64 = sample.timestamp_ms - prev.timestamp_ms;
            let elapsed_ms = elapsed_u64.min(i32::MAX as u64) as i32;
            if self.should_report_signal_delta(sample.ran, prev.rsrp_dbm, sample.rsrp_dbm, elapsed_ms)
            {
                self.last_reported_signals[idx] = sample;
                true
            } else {
                false
            }
        } else {
            self.last_reported_signals.push(sample);
            true
        }
    }
}

impl Default for NasDmsEngine {
    fn default() -> Self {
        Self::new()
    }
}

/// Returns the threshold interval index for `value_dbm` against sorted `thresholds`.
fn threshold_bucket(thresholds: &[i32], value_dbm: i32) -> usize {
    thresholds.partition_point(|&t| t <= value_dbm)
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn sample_lte_cell(pci: i32, registered: bool, rsrp_dbm: i32) -> CellInfoV12 {
        CellInfoV12 {
            cell_type: CellInfoType::Lte,
            registered,
            mcc: 510,
            mnc: 10,
            ci: 0x01A2_B3C4,
            pci,
            tac: 12345,
            earfcn_or_nrarfcn: 1850,
            rsrp_dbm,
            rsrq_db: -9,
            sinr_db: 14,
        }
    }

    fn sample_nr_cell(pci: i32, registered: bool, rsrp_dbm: i32) -> CellInfoV12 {
        CellInfoV12 {
            cell_type: CellInfoType::Nr,
            registered,
            mcc: 510,
            mnc: 10,
            ci: 0x0001_0000_0000_1234,
            pci,
            tac: 54321,
            earfcn_or_nrarfcn: 632_628,
            rsrp_dbm,
            rsrq_db: -11,
            sinr_db: 18,
        }
    }

    #[test]
    fn qmi_nas_and_dms_constants_match_ghidra_table() {
        assert_eq!(QMI_NAS_NETWORK_SCAN_REQ, 0x0021);
        assert_eq!(QMI_NAS_GET_SERVING_SYSTEM_REQ, 0x0024);
        assert_eq!(QMI_NAS_SET_SYSTEM_SELECTION_PREFERENCE_REQ, 0x0033);
        assert_eq!(QMI_NAS_GET_SYSTEM_SELECTION_PREFERENCE_REQ, 0x0034);
        assert_eq!(QMI_NAS_GET_OPERATOR_NAME_DATA_REQ, 0x0039);
        assert_eq!(QMI_NAS_GET_CELL_LOCATION_INFO_REQ, 0x0043);
        assert_eq!(QMI_NAS_GET_PLMN_NAME_REQ, 0x0044);
        assert_eq!(QMI_NAS_GET_SYS_INFO_REQ, 0x004d);
        assert_eq!(QMI_NAS_GET_SIG_INFO_REQ, 0x004f);
        assert_eq!(QMI_NAS_CONFIG_SIG_INFO2_REQ, 0x0067);
        assert_eq!(QMI_NAS_GET_5G_SIGNAL_STRENGTH_IND, 0x008b);

        assert_eq!(QMI_DMS_GET_DEVICE_MFR_REQ, 0x0021);
        assert_eq!(QMI_DMS_GET_DEVICE_MODEL_ID_REQ, 0x0022);
        assert_eq!(QMI_DMS_GET_DEVICE_REV_ID_REQ, 0x0023);
        assert_eq!(QMI_DMS_GET_DEVICE_SERIAL_NUMBERS_REQ, 0x0025);
        assert_eq!(QMI_DMS_GET_OPERATING_MODE_REQ, 0x002d);
        assert_eq!(QMI_DMS_SET_OPERATING_MODE_REQ, 0x002e);
        assert_eq!(QMI_DMS_GET_TIME_REQ, 0x002f);
        assert_eq!(QMI_DMS_GET_SW_VERSION_REQ, 0x0051);
    }

    #[test]
    fn module_domains_and_codecs() {
        let mut nas = NasModule::new();
        assert_eq!(nas.service_id(), QMI_SERVICE_NAS);
        assert_eq!(nas.msg_domain_size(), 126);
        assert!(!nas.is_ready());
        nas.set_ready(true);
        assert!(nas.is_ready());
        assert!(nas.handles_core_qmi_msg(QMI_NAS_GET_CELL_LOCATION_INFO_REQ));
        assert!(nas.handles_core_qmi_msg(QMI_NAS_GET_5G_SIGNAL_STRENGTH_IND));
        assert!(!nas.handles_core_qmi_msg(0xFFFF));

        let dms = DmsModule::new();
        assert_eq!(dms.service_id(), QMI_SERVICE_DMS);
        assert_eq!(dms.msg_domain_size(), 13);
        assert!(dms.handles_core_qmi_msg(QMI_DMS_SET_OPERATING_MODE_REQ));
        assert!(dms.handles_core_qmi_msg(QMI_DMS_GET_SW_VERSION_REQ));
        assert!(!dms.handles_core_qmi_msg(0x0099));

        let tlv = dms.encode_operating_mode_tlv(DmsOperatingMode::Online);
        assert_eq!(tlv, [0x01, 0x01, 0x00, 0x00]);
        assert_eq!(
            dms.decode_operating_mode_tlv(&tlv),
            Ok(DmsOperatingMode::Online)
        );

        let wrapped = [0x02, 0x02, 0x00, 0xAA, 0xBB, 0x01, 0x01, 0x00, 0x06];
        assert_eq!(
            dms.decode_operating_mode_tlv(&wrapped),
            Ok(DmsOperatingMode::PersistentLowPower)
        );

        let bad_mode = [0x01, 0x01, 0x00, 0x09];
        assert_eq!(
            dms.decode_operating_mode_tlv(&bad_mode),
            Err(NasDmsError::InvalidOperatingMode(9))
        );
    }

    #[test]
    fn enum_repr_roundtrips() {
        assert_eq!(CellInfoType::Gsm as u32, 1);
        assert_eq!(CellInfoType::Cdma as u32, 2);
        assert_eq!(CellInfoType::Lte as u32, 3);
        assert_eq!(CellInfoType::Wcdma as u32, 4);
        assert_eq!(CellInfoType::Tdscdma as u32, 5);
        assert_eq!(CellInfoType::Nr as u32, 6);
        assert_eq!(CellInfoType::from_u32(6), Some(CellInfoType::Nr));
        assert_eq!(CellInfoType::from_u32(0), None);
        assert_eq!(CellInfoType::from_u32(7), None);

        for raw in 0u8..=6 {
            let mode = DmsOperatingMode::from_u8(raw).expect("valid operating mode");
            assert_eq!(mode.as_u8(), raw);
        }
        assert_eq!(DmsOperatingMode::from_u8(7), None);
        assert!(DmsOperatingMode::Online.is_radio_on());
        assert!(DmsOperatingMode::FactoryTest.is_radio_on());
        assert!(!DmsOperatingMode::LowPower.is_radio_on());
        assert!(!DmsOperatingMode::Offline.is_radio_on());
    }

    #[test]
    fn operating_mode_transition_resets_registration_on_radio_off() {
        let mut engine = NasDmsEngine::new();
        assert_eq!(engine.operating_mode(), DmsOperatingMode::LowPower);

        engine.set_operating_mode(DmsOperatingMode::Online);
        engine.update_registration(RegistrationInfo {
            voice_state: RegistrationState::RegisteredHome,
            data_state: RegistrationState::RegisteredHome,
            rat: CellInfoType::Nr,
            mcc: 510,
            mnc: 10,
            tac: 54321,
            cell_id: 999,
            operator_long: String::from("Telkomsel"),
            operator_short: String::from("TSEL"),
            endc_available: true,
            dcnr_restricted: false,
        });
        engine.update_cell_info_ncl(vec![sample_nr_cell(101, true, -88)]);
        assert!(engine.registration_state().data_state.is_registered());
        assert_eq!(engine.serving_cells().len(), 1);

        assert_eq!(
            engine.set_operating_mode_raw(DmsOperatingMode::LowPower as u8),
            Ok(DmsOperatingMode::LowPower)
        );
        assert_eq!(
            engine.registration_state().voice_state,
            RegistrationState::NotRegistered
        );
        assert_eq!(
            engine.registration_state().data_state,
            RegistrationState::NotRegistered
        );
        assert!(!engine.registration_state().endc_available);
        assert!(engine.serving_cells().is_empty());
        assert_eq!(engine.get_cell_info_list().len(), 1);
    }

    #[test]
    fn ncl_update_orders_serving_first_and_deduplicates() {
        let mut engine = NasDmsEngine::new();
        engine.update_cell_info_ncl(vec![
            sample_lte_cell(202, false, -105),
            sample_lte_cell(101, true, -92),
            sample_lte_cell(202, false, -101), // fresher duplicate
            sample_nr_cell(303, true, -85),
        ]);

        let list = engine.get_cell_info_list();
        assert_eq!(list.len(), 3);
        assert!(list[0].registered);
        assert_eq!(list[0].pci, 101);
        assert!(list[1].registered);
        assert_eq!(list[1].pci, 303);
        assert!(!list[2].registered);
        assert_eq!(list[2].pci, 202);
        assert_eq!(list[2].rsrp_dbm, -101);
    }

    #[test]
    fn signal_criteria_validation_and_threshold_hysteresis() {
        let mut engine = NasDmsEngine::new();

        // Reject negative hysteresis
        assert_eq!(
            engine.set_signal_criteria(SignalReportingCriteria {
                ran: CellInfoType::Lte.as_u32(),
                hysteresis_ms: -1,
                hysteresis_db: 3,
                thresholds_dbm: vec![-115, -105, -95, -85],
                enabled: true,
            }),
            Err(NasDmsError::InvalidHysteresis)
        );

        // Reject unsorted/duplicate thresholds
        assert_eq!(
            engine.set_signal_criteria(SignalReportingCriteria {
                ran: CellInfoType::Lte.as_u32(),
                hysteresis_ms: 1000,
                hysteresis_db: 3,
                thresholds_dbm: vec![-105, -115],
                enabled: true,
            }),
            Err(NasDmsError::UnsortedThresholds)
        );

        // Valid LTE criteria
        let criteria = SignalReportingCriteria {
            ran: CellInfoType::Lte.as_u32(),
            hysteresis_ms: 3000,
            hysteresis_db: 3,
            thresholds_dbm: vec![-115, -105, -95, -85],
            enabled: true,
        };
        assert_eq!(engine.set_signal_criteria(criteria.clone()), Ok(()));

        // Verify SIG_INFO2 encoding
        let encoded = engine.nas_module().encode_sig_info2_payload(&criteria);
        assert_eq!(encoded.len(), 9 + 4 * 4);
        assert_eq!(encoded[8], 4);

        // Crosses -95 threshold with delta 4 dB and elapsed >= 3000ms -> report
        assert!(engine.should_report_signal_delta(CellInfoType::Lte.as_u32(), -97, -93, 3500));

        // Crosses -95 threshold but elapsed < 3000ms -> suppressed by time hysteresis
        assert!(!engine.should_report_signal_delta(CellInfoType::Lte.as_u32(), -97, -93, 2999));

        // Crosses -95 threshold but delta (2 dB) < hysteresis_db (3 dB) -> suppressed
        assert!(!engine.should_report_signal_delta(CellInfoType::Lte.as_u32(), -96, -94, 5000));

        // Large delta within same bucket (-104 to -96) -> does not cross threshold
        assert!(!engine.should_report_signal_delta(CellInfoType::Lte.as_u32(), -104, -96, 5000));

        // Disabled criteria suppresses all reports
        let mut disabled = criteria;
        disabled.enabled = false;
        assert_eq!(engine.set_signal_criteria(disabled), Ok(()));
        assert!(!engine.should_report_signal_delta(CellInfoType::Lte.as_u32(), -120, -80, 10_000));
    }

    #[test]
    fn stateful_signal_sample_ingestion() {
        let mut engine = NasDmsEngine::new();
        engine
            .set_signal_criteria(SignalReportingCriteria {
                ran: CellInfoType::Nr.as_u32(),
                hysteresis_ms: 2000,
                hysteresis_db: 4,
                thresholds_dbm: vec![],
                enabled: true,
            })
            .expect("valid criteria");

        // First sample is always reported
        assert!(engine.ingest_signal_sample(SignalSample {
            ran: CellInfoType::Nr.as_u32(),
            rsrp_dbm: -90,
            rsrq_db: -10,
            sinr_db: 15,
            timestamp_ms: 1000,
        }));

        // Too soon (elapsed 1500ms < 2000ms) -> suppressed
        assert!(!engine.ingest_signal_sample(SignalSample {
            ran: CellInfoType::Nr.as_u32(),
            rsrp_dbm: -80,
            rsrq_db: -9,
            sinr_db: 20,
            timestamp_ms: 2500,
        }));

        // Enough time (elapsed 2500ms), small delta (2 dB < 4 dB) -> suppressed
        assert!(!engine.ingest_signal_sample(SignalSample {
            ran: CellInfoType::Nr.as_u32(),
            rsrp_dbm: -88,
            rsrq_db: -10,
            sinr_db: 16,
            timestamp_ms: 3500,
        }));

        // Enough time and delta >= 4 dB -> reported
        assert!(engine.ingest_signal_sample(SignalSample {
            ran: CellInfoType::Nr.as_u32(),
            rsrp_dbm: -85,
            rsrq_db: -9,
            sinr_db: 19,
            timestamp_ms: 4000,
        }));
    }
}
