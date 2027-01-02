// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Pure-Rust zero-copy QMI LOC v02 (Service ID `0x10`, IDL Version `2`) wire codec.
//!
//! All message IDs and TLV schemas in this module are verified directly against
//! the SM8735 (`onyx`) `loc_qmi_idl_service_object_v02` table in `libloc_api_v02.so`.
//! Every decode routine performs strict checked bounds validation and never panics
//! on truncated, corrupted, or adversarial modem payloads.

// ---------------------------------------------------------------------------
// Generic QMI 7-byte Header & TLV Framing
// ---------------------------------------------------------------------------

pub const QMI_CTL_REQ: u8 = 0x00;
pub const QMI_CTL_RESP: u8 = 0x02;
pub const QMI_CTL_IND: u8 = 0x04;

pub const QMI_HDR_LEN: usize = 7;
pub const QMI_TLV_HDR_LEN: usize = 3;

pub const QMI_TLV_RESULT_CODE: u8 = 0x02;
pub const QMI_RESULT_SUCCESS: u16 = 0x0000;
pub const QMI_RESULT_FAILURE: u16 = 0x0001;

pub const QMI_ERR_NONE: u16 = 0x0000;
pub const QMI_ERR_MALFORMED_MSG: u16 = 0x0001;
pub const QMI_ERR_NOT_SUPPORTED: u16 = 0x005E;

/// QMI LOC Service ID (`0x10`) and IDL version (`2`).
pub const QMI_LOC_SERVICE_ID: u32 = 0x10;
pub const QMI_LOC_IDL_VERSION: u32 = 2;

// ---------------------------------------------------------------------------
// Verified QMI LOC v02 Message IDs (from SM8735 `libloc_api_v02.so`)
// ---------------------------------------------------------------------------

pub const QMI_LOC_INFORM_CLIENT_REVISION_REQ_V02: u16 = 0x0020;
pub const QMI_LOC_REG_EVENTS_REQ_V02: u16 = 0x0021;
pub const QMI_LOC_START_REQ_V02: u16 = 0x0022;
pub const QMI_LOC_STOP_REQ_V02: u16 = 0x0023;
pub const QMI_LOC_EVENT_POSITION_REPORT_IND_V02: u16 = 0x0024;
pub const QMI_LOC_EVENT_GNSS_SV_INFO_IND_V02: u16 = 0x0025;
pub const QMI_LOC_EVENT_NMEA_IND_V02: u16 = 0x0026;
pub const QMI_LOC_EVENT_NI_NOTIFY_VERIFY_REQ_IND_V02: u16 = 0x0027;
pub const QMI_LOC_EVENT_INJECT_TIME_REQ_IND_V02: u16 = 0x0028;
pub const QMI_LOC_EVENT_INJECT_PREDICTED_ORBITS_REQ_IND_V02: u16 = 0x0029;
pub const QMI_LOC_EVENT_INJECT_POSITION_REQ_IND_V02: u16 = 0x002A;
pub const QMI_LOC_EVENT_ENGINE_STATE_IND_V02: u16 = 0x002B;
pub const QMI_LOC_EVENT_FIX_SESSION_STATE_IND_V02: u16 = 0x002C;
pub const QMI_LOC_EVENT_LOCATION_SERVER_CONNECTION_REQ_IND_V02: u16 = 0x0031;
pub const QMI_LOC_GET_SERVICE_REVISION_REQ_V02: u16 = 0x0032;
pub const QMI_LOC_INJECT_PREDICTED_ORBITS_DATA_REQ_V02: u16 = 0x0035;
pub const QMI_LOC_INJECT_UTC_TIME_REQ_V02: u16 = 0x0038;
pub const QMI_LOC_INJECT_POSITION_REQ_V02: u16 = 0x0039;
pub const QMI_LOC_SET_ENGINE_LOCK_REQ_V02: u16 = 0x003A;
pub const QMI_LOC_GET_ENGINE_LOCK_REQ_V02: u16 = 0x003B;
pub const QMI_LOC_SET_NMEA_TYPES_REQ_V02: u16 = 0x003E;
pub const QMI_LOC_SET_LOW_POWER_MODE_REQ_V02: u16 = 0x0040;
pub const QMI_LOC_SET_SERVER_REQ_V02: u16 = 0x0042;
pub const QMI_LOC_DELETE_ASSIST_DATA_REQ_V02: u16 = 0x0044;
pub const QMI_LOC_SET_OPERATION_MODE_REQ_V02: u16 = 0x004A;
pub const QMI_LOC_INFORM_LOCATION_SERVER_CONN_STATUS_REQ_V02: u16 = 0x0053;
pub const QMI_LOC_SET_PROTOCOL_CONFIG_PARAMETERS_REQ_V02: u16 = 0x0054;
pub const QMI_LOC_SET_POSITION_ENGINE_CONFIG_PARAMETERS_REQ_V02: u16 = 0x005E;
pub const QMI_LOC_EVENT_GNSS_MEASUREMENT_REPORT_IND_V02: u16 = 0x0086;
pub const QMI_LOC_SET_GNSS_CONSTELL_REPORT_CONFIG_V02: u16 = 0x0088;
pub const QMI_LOC_DELETE_GNSS_SERVICE_DATA_REQ_V02: u16 = 0x00A6;
/// SM8735+ modems use `0x00A7` (`QMI_LOC_INJECT_XTRA_DATA_REQ_V02`) instead of legacy `0x0035`.
pub const QMI_LOC_INJECT_XTRA_DATA_REQ_V02: u16 = 0x00A7;
pub const QMI_LOC_SET_BLACKLIST_SV_REQ_V02: u16 = 0x00B6;
pub const QMI_LOC_SET_CONSTELLATION_CONTROL_REQ_V02: u16 = 0x00B8;
pub const QMI_LOC_EVENT_ENGINE_LOCK_STATE_IND_V02: u16 = 0x00BB;
pub const QMI_LOC_QUERY_GNSS_ENERGY_CONSUMED_REQ_V02: u16 = 0x00CC;

// ---------------------------------------------------------------------------
// QMI LOC Event Registration Bitmasks (`QMI_LOC_REG_EVENTS_REQ_V02` TLV 0x01)
// ---------------------------------------------------------------------------

pub const QMI_LOC_EVENT_MASK_POSITION_REPORT: u64 = 1u64 << 0;
pub const QMI_LOC_EVENT_MASK_GNSS_SV_INFO: u64 = 1u64 << 1;
pub const QMI_LOC_EVENT_MASK_NMEA: u64 = 1u64 << 2;
pub const QMI_LOC_EVENT_MASK_NI_NOTIFY_VERIFY_REQ: u64 = 1u64 << 3;
pub const QMI_LOC_EVENT_MASK_INJECT_TIME_REQ: u64 = 1u64 << 4;
pub const QMI_LOC_EVENT_MASK_INJECT_PREDICTED_ORBITS_REQ: u64 = 1u64 << 5;
pub const QMI_LOC_EVENT_MASK_INJECT_POSITION_REQ: u64 = 1u64 << 6;
pub const QMI_LOC_EVENT_MASK_ENGINE_STATE: u64 = 1u64 << 7;
pub const QMI_LOC_EVENT_MASK_FIX_SESSION_STATE: u64 = 1u64 << 8;
pub const QMI_LOC_EVENT_MASK_LOCATION_SERVER_CONN_REQ: u64 = 1u64 << 13;
pub const QMI_LOC_EVENT_MASK_GNSS_MEASUREMENT_REPORT: u64 = 1u64 << 26;
pub const QMI_LOC_EVENT_MASK_ENGINE_LOCK_STATE: u64 = 1u64 << 38;

// ---------------------------------------------------------------------------
// QMI LOC Enumerations
// ---------------------------------------------------------------------------

pub const QMI_LOC_FIX_RECURRENCE_PERIODIC: u32 = 1;
pub const QMI_LOC_FIX_RECURRENCE_SINGLE: u32 = 2;

pub const QMI_LOC_ACCURACY_LOW: u32 = 1;
pub const QMI_LOC_ACCURACY_MED: u32 = 2;
pub const QMI_LOC_ACCURACY_HIGH: u32 = 3;

pub const QMI_LOC_INTERMEDIATE_REPORT_ON: u32 = 1;
pub const QMI_LOC_INTERMEDIATE_REPORT_OFF: u32 = 2;

pub const QMI_LOC_OPER_MODE_DEFAULT: u32 = 1;
pub const QMI_LOC_OPER_MODE_MSB: u32 = 2;
pub const QMI_LOC_OPER_MODE_MSA: u32 = 3;
pub const QMI_LOC_OPER_MODE_STANDALONE: u32 = 4;

pub const QMI_LOC_SESS_STATUS_SUCCESS: u32 = 0;
pub const QMI_LOC_SESS_STATUS_IN_PROGRESS: u32 = 1;
pub const QMI_LOC_SESS_STATUS_GENERAL_FAILURE: u32 = 2;
pub const QMI_LOC_SESS_STATUS_TIMEOUT: u32 = 3;
pub const QMI_LOC_SESS_STATUS_USER_END: u32 = 4;

pub const QMI_LOC_ENGINE_STATE_ON: u32 = 1;
pub const QMI_LOC_ENGINE_STATE_OFF: u32 = 2;

pub const QMI_LOC_FIX_SESSION_STARTED: u32 = 1;
pub const QMI_LOC_FIX_SESSION_FINISHED: u32 = 2;

pub const QMI_LOC_SERVER_TYPE_CDMA_PDE: u32 = 1;
pub const QMI_LOC_SERVER_TYPE_CDMA_MPC: u32 = 2;
pub const QMI_LOC_SERVER_TYPE_UMTS_SLP: u32 = 3;

pub const QMI_LOC_SERVER_REQUEST_OPEN: u32 = 1;
pub const QMI_LOC_SERVER_REQUEST_CLOSE: u32 = 2;

pub const QMI_LOC_SERVER_CONN_STATUS_SUCCESS: u32 = 1;
pub const QMI_LOC_SERVER_CONN_STATUS_FAILURE: u32 = 2;

pub const QMI_LOC_NMEA_MASK_GGA: u32 = 0x0000_0001;
pub const QMI_LOC_NMEA_MASK_RMC: u32 = 0x0000_0002;
pub const QMI_LOC_NMEA_MASK_GSV: u32 = 0x0000_0004;
pub const QMI_LOC_NMEA_MASK_GSA: u32 = 0x0000_0008;
pub const QMI_LOC_NMEA_MASK_VTG: u32 = 0x0000_0010;
pub const QMI_LOC_NMEA_MASK_ALL_STANDARD: u32 = 0x0003_FFFF;

pub const QMI_LOC_ORBITS_CHUNK_MAX: usize = 1024;
pub const QMI_LOC_ORBITS_FORMAT_XTRA: u32 = 0;

/// QMI LOC native `qmiLocSvSystemEnumT_v02`.
pub const QMI_LOC_SV_SYSTEM_GPS: u32 = 1;
pub const QMI_LOC_SV_SYSTEM_GALILEO: u32 = 2;
pub const QMI_LOC_SV_SYSTEM_SBAS: u32 = 3;
pub const QMI_LOC_SV_SYSTEM_COMPASS: u32 = 4;
pub const QMI_LOC_SV_SYSTEM_GLONASS: u32 = 5;
pub const QMI_LOC_SV_SYSTEM_BDS: u32 = 6;
pub const QMI_LOC_SV_SYSTEM_QZSS: u32 = 7;
pub const QMI_LOC_SV_SYSTEM_NAVIC: u32 = 8;

/// Android AIDL `GnssConstellationType` values.
pub const ANDROID_CONSTELLATION_UNKNOWN: i32 = 0;
pub const ANDROID_CONSTELLATION_GPS: i32 = 1;
pub const ANDROID_CONSTELLATION_SBAS: i32 = 2;
pub const ANDROID_CONSTELLATION_GLONASS: i32 = 3;
pub const ANDROID_CONSTELLATION_QZSS: i32 = 4;
pub const ANDROID_CONSTELLATION_BEIDOU: i32 = 5;
pub const ANDROID_CONSTELLATION_GALILEO: i32 = 6;
pub const ANDROID_CONSTELLATION_IRNSS: i32 = 7;

/// Maximum SV records decoded into a fixed stack snapshot.
pub const MAX_DECODED_SVS: usize = 64;
/// Maximum raw measurements decoded per report snapshot.
pub const MAX_DECODED_MEASUREMENTS: usize = 32;

// ---------------------------------------------------------------------------
// QMI Header, TLV Iterator & Stack Writer
// ---------------------------------------------------------------------------

/// Decoded 7-byte QMI message header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QmiHeader {
    pub ctl_flag: u8,
    pub txn_id: u16,
    pub msg_id: u16,
    pub msg_len: u16,
}

impl QmiHeader {
    /// Decodes a 7-byte QMI header and returns `(header, tlv_payload)`.
    #[inline]
    pub fn decode(pkt: &[u8]) -> Option<(Self, &[u8])> {
        if pkt.len() < QMI_HDR_LEN {
            return None;
        }
        let ctl_flag = pkt[0];
        let txn_id = u16::from_le_bytes([pkt[1], pkt[2]]);
        let msg_id = u16::from_le_bytes([pkt[3], pkt[4]]);
        let msg_len = u16::from_le_bytes([pkt[5], pkt[6]]);
        let end = QMI_HDR_LEN.checked_add(msg_len as usize)?;
        if end > pkt.len() {
            return None;
        }
        Some((
            Self {
                ctl_flag,
                txn_id,
                msg_id,
                msg_len,
            },
            &pkt[QMI_HDR_LEN..end],
        ))
    }
}

/// Zero-copy iterator over QMI TLVs (`type: u8, len: u16 LE, value: [u8; len]`).
pub struct QmiTlvIter<'a> {
    rem: &'a [u8],
}

impl<'a> QmiTlvIter<'a> {
    #[inline]
    pub const fn new(payload: &'a [u8]) -> Self {
        Self { rem: payload }
    }
}

impl<'a> Iterator for QmiTlvIter<'a> {
    type Item = (u8, &'a [u8]);

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        if self.rem.len() < QMI_TLV_HDR_LEN {
            self.rem = &[];
            return None;
        }
        let ty = self.rem[0];
        let len = u16::from_le_bytes([self.rem[1], self.rem[2]]) as usize;
        let end = QMI_TLV_HDR_LEN.checked_add(len)?;
        if end > self.rem.len() {
            self.rem = &[];
            return None;
        }
        let val = &self.rem[QMI_TLV_HDR_LEN..end];
        self.rem = &self.rem[end..];
        Some((ty, val))
    }
}

#[inline]
pub fn find_tlv(payload: &[u8], tlv_type: u8) -> Option<&[u8]> {
    QmiTlvIter::new(payload)
        .find(|&(t, _)| t == tlv_type)
        .map(|(_, v)| v)
}

#[inline]
pub fn read_result_tlv(payload: &[u8]) -> Option<(u16, u16)> {
    let v = find_tlv(payload, QMI_TLV_RESULT_CODE)?;
    if v.len() < 4 {
        return None;
    }
    Some((
        u16::from_le_bytes([v[0], v[1]]),
        u16::from_le_bytes([v[2], v[3]]),
    ))
}

/// Zero-allocation QMI message writer over a caller-provided buffer.
pub struct QmiWriter<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl<'a> QmiWriter<'a> {
    #[inline]
    pub fn new(buf: &'a mut [u8], ctl_flag: u8, txn_id: u16, msg_id: u16) -> Option<Self> {
        if buf.len() < QMI_HDR_LEN {
            return None;
        }
        buf[0] = ctl_flag;
        buf[1..3].copy_from_slice(&txn_id.to_le_bytes());
        buf[3..5].copy_from_slice(&msg_id.to_le_bytes());
        buf[5..7].copy_from_slice(&0u16.to_le_bytes());
        Some(Self {
            buf,
            pos: QMI_HDR_LEN,
        })
    }

    #[inline]
    pub fn put_tlv(&mut self, ty: u8, val: &[u8]) -> bool {
        if val.len() > u16::MAX as usize {
            return false;
        }
        let Some(end) = self
            .pos
            .checked_add(QMI_TLV_HDR_LEN)
            .and_then(|p| p.checked_add(val.len()))
        else {
            return false;
        };
        if end > self.buf.len() {
            return false;
        }
        self.buf[self.pos] = ty;
        self.buf[self.pos + 1..self.pos + 3].copy_from_slice(&(val.len() as u16).to_le_bytes());
        self.buf[self.pos + 3..end].copy_from_slice(val);
        self.pos = end;
        true
    }

    #[inline]
    pub fn put_u8(&mut self, ty: u8, v: u8) -> bool {
        self.put_tlv(ty, &[v])
    }

    #[inline]
    pub fn put_u16(&mut self, ty: u8, v: u16) -> bool {
        self.put_tlv(ty, &v.to_le_bytes())
    }

    #[inline]
    pub fn put_u32(&mut self, ty: u8, v: u32) -> bool {
        self.put_tlv(ty, &v.to_le_bytes())
    }

    #[inline]
    pub fn put_u64(&mut self, ty: u8, v: u64) -> bool {
        self.put_tlv(ty, &v.to_le_bytes())
    }

    #[inline]
    pub fn put_f32(&mut self, ty: u8, v: f32) -> bool {
        self.put_tlv(ty, &v.to_le_bytes())
    }

    #[inline]
    pub fn put_f64(&mut self, ty: u8, v: f64) -> bool {
        self.put_tlv(ty, &v.to_le_bytes())
    }

    /// Finalizes the 7-byte header payload length and returns total packet byte count.
    #[inline]
    pub fn finish(self) -> usize {
        let payload_len = (self.pos - QMI_HDR_LEN) as u16;
        self.buf[5..7].copy_from_slice(&payload_len.to_le_bytes());
        self.pos
    }
}

// ---------------------------------------------------------------------------
// QMI LOC v02 Request Parameter Structs & Encoders
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StartParams {
    pub session_id: u8,
    pub recurrence: u32,
    pub accuracy_level: u32,
    pub intermediate_report: u32,
    pub min_interval_ms: u32,
    pub low_power_mode: bool,
}

impl Default for StartParams {
    fn default() -> Self {
        Self {
            session_id: 1,
            recurrence: QMI_LOC_FIX_RECURRENCE_PERIODIC,
            accuracy_level: QMI_LOC_ACCURACY_HIGH,
            intermediate_report: QMI_LOC_INTERMEDIATE_REPORT_OFF,
            min_interval_ms: 1000,
            low_power_mode: false,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct InjectPositionParams {
    pub has_lat_lon: bool,
    pub latitude_deg: f64,
    pub longitude_deg: f64,
    pub has_hor_unc: bool,
    pub hor_unc_circular_m: f32,
    pub has_altitude: bool,
    pub altitude_ellipsoid_m: f32,
    pub has_vert_unc: bool,
    pub vert_unc_m: f32,
    pub timestamp_utc_ms: u64,
    pub position_src: u32,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ProtocolConfigParams {
    pub supl_version: Option<u32>,
    pub lpp_profile: Option<u32>,
    pub glonass_protocol: Option<u32>,
    pub supl_mode: Option<u32>,
    pub es_extension_sec: Option<u32>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PositionEngineConfigParams {
    pub injected_position_control: Option<u8>,
    pub filter_sv_used_control: Option<u8>,
    pub enable_measurements: Option<u8>,
    pub enable_nmea: Option<u8>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BlacklistSvMasks {
    pub glo_mask: u64,
    pub bds_mask: u64,
    pub gal_mask: u64,
    pub qzss_mask: u64,
    pub navic_mask: u64,
    pub gps_mask: u64,
}

/// Encodes `QMI_LOC_INFORM_CLIENT_REVISION_REQ_V02` (`0x0020`).
pub fn encode_inform_client_revision(buf: &mut [u8], txn_id: u16, revision: u32) -> Option<usize> {
    let mut w = QmiWriter::new(buf, QMI_CTL_REQ, txn_id, QMI_LOC_INFORM_CLIENT_REVISION_REQ_V02)?;
    if !w.put_u32(0x01, revision) {
        return None;
    }
    Some(w.finish())
}

/// Encodes `QMI_LOC_REG_EVENTS_REQ_V02` (`0x0021`).
pub fn encode_reg_events(buf: &mut [u8], txn_id: u16, event_mask: u64) -> Option<usize> {
    let mut w = QmiWriter::new(buf, QMI_CTL_REQ, txn_id, QMI_LOC_REG_EVENTS_REQ_V02)?;
    if !w.put_u64(0x01, event_mask) {
        return None;
    }
    Some(w.finish())
}

/// Encodes `QMI_LOC_START_REQ_V02` (`0x0022`).
pub fn encode_start(buf: &mut [u8], txn_id: u16, params: &StartParams) -> Option<usize> {
    let mut w = QmiWriter::new(buf, QMI_CTL_REQ, txn_id, QMI_LOC_START_REQ_V02)?;
    if !w.put_u8(0x01, params.session_id)
        || !w.put_u32(0x10, params.recurrence)
        || !w.put_u32(0x11, params.accuracy_level)
        || !w.put_u32(0x12, params.intermediate_report)
        || !w.put_u32(0x13, params.min_interval_ms)
    {
        return None;
    }
    if params.low_power_mode && !w.put_u8(0x19, 1) {
        return None;
    }
    Some(w.finish())
}

/// Encodes `QMI_LOC_STOP_REQ_V02` (`0x0023`).
pub fn encode_stop(buf: &mut [u8], txn_id: u16, session_id: u8) -> Option<usize> {
    let mut w = QmiWriter::new(buf, QMI_CTL_REQ, txn_id, QMI_LOC_STOP_REQ_V02)?;
    if !w.put_u8(0x01, session_id) {
        return None;
    }
    Some(w.finish())
}

/// Encodes `QMI_LOC_INJECT_UTC_TIME_REQ_V02` (`0x0038`).
pub fn encode_inject_utc_time(
    buf: &mut [u8],
    txn_id: u16,
    time_utc_ms: u64,
    time_unc_ms: u32,
) -> Option<usize> {
    let mut w = QmiWriter::new(buf, QMI_CTL_REQ, txn_id, QMI_LOC_INJECT_UTC_TIME_REQ_V02)?;
    if !w.put_u64(0x01, time_utc_ms) || !w.put_u32(0x02, time_unc_ms) {
        return None;
    }
    Some(w.finish())
}

/// Encodes `QMI_LOC_INJECT_POSITION_REQ_V02` (`0x0039`).
pub fn encode_inject_position(
    buf: &mut [u8],
    txn_id: u16,
    params: &InjectPositionParams,
) -> Option<usize> {
    let mut w = QmiWriter::new(buf, QMI_CTL_REQ, txn_id, QMI_LOC_INJECT_POSITION_REQ_V02)?;
    if params.has_lat_lon {
        if !w.put_f64(0x10, params.latitude_deg) || !w.put_f64(0x11, params.longitude_deg) {
            return None;
        }
    }
    if params.has_hor_unc {
        if !w.put_f32(0x12, params.hor_unc_circular_m) || !w.put_u8(0x13, 68) {
            return None;
        }
    }
    if params.has_altitude && !w.put_f32(0x15, params.altitude_ellipsoid_m) {
        return None;
    }
    if params.has_vert_unc && !w.put_f32(0x17, params.vert_unc_m) {
        return None;
    }
    if params.timestamp_utc_ms != 0 && !w.put_u64(0x1B, params.timestamp_utc_ms) {
        return None;
    }
    if !w.put_u32(0x1D, params.position_src) {
        return None;
    }
    Some(w.finish())
}

/// Encodes `QMI_LOC_SET_ENGINE_LOCK_REQ_V02` (`0x003A`).
pub fn encode_set_engine_lock(buf: &mut [u8], txn_id: u16, lock_type: u32) -> Option<usize> {
    let mut w = QmiWriter::new(buf, QMI_CTL_REQ, txn_id, QMI_LOC_SET_ENGINE_LOCK_REQ_V02)?;
    if !w.put_u32(0x01, lock_type) {
        return None;
    }
    Some(w.finish())
}

/// Encodes `QMI_LOC_GET_ENGINE_LOCK_REQ_V02` (`0x003B`).
pub fn encode_get_engine_lock(buf: &mut [u8], txn_id: u16) -> Option<usize> {
    let mut w = QmiWriter::new(buf, QMI_CTL_REQ, txn_id, QMI_LOC_GET_ENGINE_LOCK_REQ_V02)?;
    // Verified in SM8735 `LocApiV02::getEngineLockStateSync`: optional TLV 0x10 = 3.
    if !w.put_u32(0x10, 3) {
        return None;
    }
    Some(w.finish())
}

/// Encodes `QMI_LOC_SET_NMEA_TYPES_REQ_V02` (`0x003E`).
pub fn encode_set_nmea_types(buf: &mut [u8], txn_id: u16, nmea_mask: u32) -> Option<usize> {
    let mut w = QmiWriter::new(buf, QMI_CTL_REQ, txn_id, QMI_LOC_SET_NMEA_TYPES_REQ_V02)?;
    if !w.put_u32(0x01, nmea_mask) {
        return None;
    }
    Some(w.finish())
}

/// Encodes `QMI_LOC_SET_LOW_POWER_MODE_REQ_V02` (`0x0040`).
pub fn encode_set_low_power_mode(buf: &mut [u8], txn_id: u16, enabled: bool) -> Option<usize> {
    let mut w = QmiWriter::new(buf, QMI_CTL_REQ, txn_id, QMI_LOC_SET_LOW_POWER_MODE_REQ_V02)?;
    if !w.put_u8(0x01, u8::from(enabled)) {
        return None;
    }
    Some(w.finish())
}

/// Encodes `QMI_LOC_SET_SERVER_REQ_V02` (`0x0042`) with `"host:port"` URL in TLV `0x12`.
pub fn encode_set_server(
    buf: &mut [u8],
    txn_id: u16,
    server_type: u32,
    url: &str,
) -> Option<usize> {
    if url.len() > 255 {
        return None;
    }
    let mut w = QmiWriter::new(buf, QMI_CTL_REQ, txn_id, QMI_LOC_SET_SERVER_REQ_V02)?;
    if !w.put_u32(0x01, server_type) || !w.put_tlv(0x12, url.as_bytes()) {
        return None;
    }
    Some(w.finish())
}

/// Encodes `QMI_LOC_DELETE_ASSIST_DATA_REQ_V02` (`0x0044`).
/// Maps Android `IGnss::GnssAidingData` flags (`0xFFFF` = delete all) onto QMI LOC TLVs.
pub fn encode_delete_assist_data(buf: &mut [u8], txn_id: u16, aiding_flags: u32) -> Option<usize> {
    let mut w = QmiWriter::new(buf, QMI_CTL_REQ, txn_id, QMI_LOC_DELETE_ASSIST_DATA_REQ_V02)?;
    let delete_all = (aiding_flags & 0xFFFF) == 0xFFFF;
    if !w.put_u8(0x01, u8::from(delete_all)) {
        return None;
    }
    if !delete_all {
        let gnss_mask = (aiding_flags & 0x07FF) as u64;
        if gnss_mask != 0 && !w.put_u64(0x11, gnss_mask) {
            return None;
        }
        if (aiding_flags & 0x8000) != 0 && !w.put_u32(0x12, 0xFFFF_FFFF) {
            return None;
        }
    }
    Some(w.finish())
}

/// Encodes `QMI_LOC_SET_OPERATION_MODE_REQ_V02` (`0x004A`).
pub fn encode_set_operation_mode(
    buf: &mut [u8],
    txn_id: u16,
    operation_mode: u32,
) -> Option<usize> {
    let mut w = QmiWriter::new(buf, QMI_CTL_REQ, txn_id, QMI_LOC_SET_OPERATION_MODE_REQ_V02)?;
    if !w.put_u32(0x01, operation_mode) {
        return None;
    }
    Some(w.finish())
}

/// Encodes `QMI_LOC_INFORM_LOCATION_SERVER_CONN_STATUS_REQ_V02` (`0x0053`).
pub fn encode_inform_server_conn_status(
    buf: &mut [u8],
    txn_id: u16,
    conn_handle: u32,
    request_type: u32,
    status_type: u32,
    apn: Option<(u32, &str)>,
    network_handle: Option<u64>,
) -> Option<usize> {
    let mut w = QmiWriter::new(
        buf,
        QMI_CTL_REQ,
        txn_id,
        QMI_LOC_INFORM_LOCATION_SERVER_CONN_STATUS_REQ_V02,
    )?;
    if !w.put_u32(0x01, conn_handle)
        || !w.put_u32(0x02, request_type)
        || !w.put_u32(0x03, status_type)
    {
        return None;
    }
    if let Some((apn_profile_type, apn_name)) = apn {
        if apn_name.len() > 100 {
            return None;
        }
        let mut apn_tlv = [0u8; 4 + 1 + 100];
        apn_tlv[0..4].copy_from_slice(&apn_profile_type.to_le_bytes());
        apn_tlv[4] = apn_name.len() as u8;
        apn_tlv[5..5 + apn_name.len()].copy_from_slice(apn_name.as_bytes());
        if !w.put_tlv(0x10, &apn_tlv[..5 + apn_name.len()]) {
            return None;
        }
    }
    if let Some(nh) = network_handle {
        if !w.put_u64(0x11, nh) {
            return None;
        }
    }
    Some(w.finish())
}

/// Encodes `QMI_LOC_SET_PROTOCOL_CONFIG_PARAMETERS_REQ_V02` (`0x0054`).
pub fn encode_set_protocol_config(
    buf: &mut [u8],
    txn_id: u16,
    cfg: &ProtocolConfigParams,
) -> Option<usize> {
    let mut w = QmiWriter::new(
        buf,
        QMI_CTL_REQ,
        txn_id,
        QMI_LOC_SET_PROTOCOL_CONFIG_PARAMETERS_REQ_V02,
    )?;
    if let Some(v) = cfg.supl_version {
        if !w.put_u32(0x12, v) {
            return None;
        }
    }
    if let Some(v) = cfg.lpp_profile {
        if !w.put_u32(0x13, v) {
            return None;
        }
    }
    if let Some(v) = cfg.glonass_protocol {
        if !w.put_u32(0x14, v) {
            return None;
        }
    }
    if let Some(v) = cfg.supl_mode {
        if !w.put_u32(0x16, v) {
            return None;
        }
    }
    if let Some(v) = cfg.es_extension_sec {
        if !w.put_u32(0x1B, v) {
            return None;
        }
    }
    Some(w.finish())
}

/// Encodes `QMI_LOC_SET_POSITION_ENGINE_CONFIG_PARAMETERS_REQ_V02` (`0x005E`).
pub fn encode_set_position_engine_config(
    buf: &mut [u8],
    txn_id: u16,
    cfg: &PositionEngineConfigParams,
) -> Option<usize> {
    let mut w = QmiWriter::new(
        buf,
        QMI_CTL_REQ,
        txn_id,
        QMI_LOC_SET_POSITION_ENGINE_CONFIG_PARAMETERS_REQ_V02,
    )?;
    if let Some(v) = cfg.injected_position_control {
        if !w.put_u8(0x10, v) {
            return None;
        }
    }
    if let Some(v) = cfg.filter_sv_used_control {
        if !w.put_u8(0x11, v) {
            return None;
        }
    }
    if let Some(v) = cfg.enable_measurements {
        if !w.put_u8(0x12, v) {
            return None;
        }
    }
    if let Some(v) = cfg.enable_nmea {
        if !w.put_u8(0x13, v) {
            return None;
        }
    }
    Some(w.finish())
}

/// Encodes `QMI_LOC_INJECT_XTRA_DATA_REQ_V02` (`0x00A7`, SM8735+) or legacy
/// `QMI_LOC_INJECT_PREDICTED_ORBITS_DATA_REQ_V02` (`0x0035`).
///
/// TLV `0x04` carries a 2-byte LE chunk length prefix (`QMI_IDL_FLAGS_SZ_IS_16`)
/// followed by up to 1024 bytes of orbit data.
pub fn encode_inject_orbits_chunk(
    buf: &mut [u8],
    txn_id: u16,
    use_xtra_v2_msg: bool,
    total_size: u32,
    total_parts: u16,
    part_num: u16,
    chunk: &[u8],
    format_type: u32,
) -> Option<usize> {
    if chunk.is_empty() || chunk.len() > QMI_LOC_ORBITS_CHUNK_MAX || part_num == 0 {
        return None;
    }
    let msg_id = if use_xtra_v2_msg {
        QMI_LOC_INJECT_XTRA_DATA_REQ_V02
    } else {
        QMI_LOC_INJECT_PREDICTED_ORBITS_DATA_REQ_V02
    };
    let mut w = QmiWriter::new(buf, QMI_CTL_REQ, txn_id, msg_id)?;
    let mut part_blob = [0u8; 2 + QMI_LOC_ORBITS_CHUNK_MAX];
    part_blob[0..2].copy_from_slice(&(chunk.len() as u16).to_le_bytes());
    part_blob[2..2 + chunk.len()].copy_from_slice(chunk);
    if !w.put_u32(0x01, total_size)
        || !w.put_u16(0x02, total_parts)
        || !w.put_u16(0x03, part_num)
        || !w.put_tlv(0x04, &part_blob[..2 + chunk.len()])
        || !w.put_u32(0x10, format_type)
    {
        return None;
    }
    Some(w.finish())
}

/// Encodes `QMI_LOC_SET_BLACKLIST_SV_REQ_V02` (`0x00B6`).
pub fn encode_set_blacklist_sv(
    buf: &mut [u8],
    txn_id: u16,
    masks: &BlacklistSvMasks,
) -> Option<usize> {
    let mut w = QmiWriter::new(buf, QMI_CTL_REQ, txn_id, QMI_LOC_SET_BLACKLIST_SV_REQ_V02)?;
    if !w.put_u64(0x10, masks.glo_mask)
        || !w.put_u64(0x11, masks.bds_mask)
        || !w.put_u64(0x12, masks.gal_mask)
        || !w.put_u64(0x13, masks.qzss_mask)
        || !w.put_u64(0x14, masks.navic_mask)
    {
        return None;
    }
    if masks.gps_mask != 0 && !w.put_u64(0x15, masks.gps_mask) {
        return None;
    }
    Some(w.finish())
}

/// Encodes `QMI_LOC_SET_CONSTELLATION_CONTROL_REQ_V02` (`0x00B8`).
pub fn encode_set_constellation_control(
    buf: &mut [u8],
    txn_id: u16,
    reset_to_default: bool,
    blacklisted_constellation_mask: u64,
) -> Option<usize> {
    let mut w = QmiWriter::new(
        buf,
        QMI_CTL_REQ,
        txn_id,
        QMI_LOC_SET_CONSTELLATION_CONTROL_REQ_V02,
    )?;
    if !w.put_u8(0x01, u8::from(reset_to_default)) {
        return None;
    }
    if !reset_to_default && !w.put_u64(0x11, blacklisted_constellation_mask) {
        return None;
    }
    Some(w.finish())
}

/// Encodes `QMI_LOC_QUERY_GNSS_ENERGY_CONSUMED_REQ_V02` (`0x00CC`, empty payload).
pub fn encode_query_gnss_energy_consumed(buf: &mut [u8], txn_id: u16) -> Option<usize> {
    let w = QmiWriter::new(
        buf,
        QMI_CTL_REQ,
        txn_id,
        QMI_LOC_QUERY_GNSS_ENERGY_CONSUMED_REQ_V02,
    )?;
    Some(w.finish())
}

// ---------------------------------------------------------------------------
// QMI LOC v02 Indication Decoders
// ---------------------------------------------------------------------------

#[inline]
fn read_u16_le(s: &[u8], off: usize) -> Option<u16> {
    let end = off.checked_add(2)?;
    let b = s.get(off..end)?;
    Some(u16::from_le_bytes([b[0], b[1]]))
}

#[inline]
fn read_u32_le(s: &[u8], off: usize) -> Option<u32> {
    let end = off.checked_add(4)?;
    let b = s.get(off..end)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

#[inline]
fn read_u64_le(s: &[u8], off: usize) -> Option<u64> {
    let end = off.checked_add(8)?;
    let b = s.get(off..end)?;
    Some(u64::from_le_bytes([
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
    ]))
}

#[inline]
fn read_f32_le(s: &[u8], off: usize) -> Option<f32> {
    read_u32_le(s, off).map(f32::from_bits)
}

#[inline]
fn read_f64_le(s: &[u8], off: usize) -> Option<f64> {
    read_u64_le(s, off).map(f64::from_bits)
}

/// Decoded `QMI_LOC_EVENT_POSITION_REPORT_IND_V02` (`0x0024`).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PositionReport {
    pub session_status: u32,
    pub session_id: u8,
    pub has_lat_lon: bool,
    pub latitude_deg: f64,
    pub longitude_deg: f64,
    pub has_hor_unc: bool,
    pub hor_unc_circular_m: f32,
    pub has_speed: bool,
    pub speed_horizontal_mps: f32,
    pub has_speed_unc: bool,
    pub speed_unc_mps: f32,
    pub has_altitude: bool,
    pub altitude_ellipsoid_m: f32,
    pub has_vert_unc: bool,
    pub vert_unc_m: f32,
    pub has_heading: bool,
    pub heading_deg: f32,
    pub has_heading_unc: bool,
    pub heading_unc_deg: f32,
    pub technology_mask: u32,
    pub pdop: f32,
    pub hdop: f32,
    pub vdop: f32,
    pub has_timestamp_utc: bool,
    pub timestamp_utc_ms: u64,
    pub leap_seconds: u8,
    pub has_gps_time: bool,
    pub gps_week: u16,
    pub gps_tow_ms: u32,
    pub time_unc_ms: f32,
    pub sv_used_count: usize,
    pub sv_used_ids: [u16; MAX_DECODED_SVS],
}

impl Default for PositionReport {
    fn default() -> Self {
        Self {
            session_status: 0,
            session_id: 0,
            has_lat_lon: false,
            latitude_deg: 0.0,
            longitude_deg: 0.0,
            has_hor_unc: false,
            hor_unc_circular_m: 0.0,
            has_speed: false,
            speed_horizontal_mps: 0.0,
            has_speed_unc: false,
            speed_unc_mps: 0.0,
            has_altitude: false,
            altitude_ellipsoid_m: 0.0,
            has_vert_unc: false,
            vert_unc_m: 0.0,
            has_heading: false,
            heading_deg: 0.0,
            has_heading_unc: false,
            heading_unc_deg: 0.0,
            technology_mask: 0,
            pdop: 0.0,
            hdop: 0.0,
            vdop: 0.0,
            has_timestamp_utc: false,
            timestamp_utc_ms: 0,
            leap_seconds: 0,
            has_gps_time: false,
            gps_week: 0,
            gps_tow_ms: 0,
            time_unc_ms: 0.0,
            sv_used_count: 0,
            sv_used_ids: [0u16; MAX_DECODED_SVS],
        }
    }
}

/// Decodes `QMI_LOC_EVENT_POSITION_REPORT_IND_V02` (`0x0024`) payload TLVs.
pub fn decode_position_report_ind(payload: &[u8]) -> Option<PositionReport> {
    let mut r = PositionReport::default();
    let mut has_status = false;
    let mut has_session_id = false;
    let mut has_lat = false;
    let mut has_lon = false;

    for (tag, val) in QmiTlvIter::new(payload) {
        match tag {
            0x01 => {
                if let Some(v) = read_u32_le(val, 0) {
                    r.session_status = v;
                    has_status = true;
                }
            }
            0x02 => {
                if let Some(&v) = val.first() {
                    r.session_id = v;
                    has_session_id = true;
                }
            }
            0x10 => {
                if let Some(v) = read_f64_le(val, 0) {
                    if v.is_finite() && (-90.0..=90.0).contains(&v) {
                        r.latitude_deg = v;
                        has_lat = true;
                    }
                }
            }
            0x11 => {
                if let Some(v) = read_f64_le(val, 0) {
                    if v.is_finite() && (-180.0..=180.0).contains(&v) {
                        r.longitude_deg = v;
                        has_lon = true;
                    }
                }
            }
            0x12 => {
                if let Some(v) = read_f32_le(val, 0) {
                    if v.is_finite() && v >= 0.0 {
                        r.hor_unc_circular_m = v;
                        r.has_hor_unc = true;
                    }
                }
            }
            0x18 => {
                if let Some(v) = read_f32_le(val, 0) {
                    if v.is_finite() && v >= 0.0 {
                        r.speed_horizontal_mps = v;
                        r.has_speed = true;
                    }
                }
            }
            0x19 => {
                if let Some(v) = read_f32_le(val, 0) {
                    if v.is_finite() && v >= 0.0 {
                        r.speed_unc_mps = v;
                        r.has_speed_unc = true;
                    }
                }
            }
            0x1A => {
                if let Some(v) = read_f32_le(val, 0) {
                    if v.is_finite() {
                        r.altitude_ellipsoid_m = v;
                        r.has_altitude = true;
                    }
                }
            }
            0x1B => {
                // Fallback to altitude wrt MSL only if ellipsoid altitude not present.
                if !r.has_altitude {
                    if let Some(v) = read_f32_le(val, 0) {
                        if v.is_finite() {
                            r.altitude_ellipsoid_m = v;
                            r.has_altitude = true;
                        }
                    }
                }
            }
            0x1C => {
                if let Some(v) = read_f32_le(val, 0) {
                    if v.is_finite() && v >= 0.0 {
                        r.vert_unc_m = v;
                        r.has_vert_unc = true;
                    }
                }
            }
            0x20 => {
                if let Some(v) = read_f32_le(val, 0) {
                    if v.is_finite() {
                        r.heading_deg = v.rem_euclid(360.0);
                        r.has_heading = true;
                    }
                }
            }
            0x21 => {
                if let Some(v) = read_f32_le(val, 0) {
                    if v.is_finite() && v >= 0.0 {
                        r.heading_unc_deg = v;
                        r.has_heading_unc = true;
                    }
                }
            }
            0x23 => {
                if let Some(v) = read_u32_le(val, 0) {
                    r.technology_mask = v;
                }
            }
            0x24 => {
                if val.len() >= 12 {
                    if let (Some(p), Some(h), Some(v)) = (
                        read_f32_le(val, 0),
                        read_f32_le(val, 4),
                        read_f32_le(val, 8),
                    ) {
                        r.pdop = p;
                        r.hdop = h;
                        r.vdop = v;
                    }
                }
            }
            0x25 => {
                if let Some(v) = read_u64_le(val, 0) {
                    r.timestamp_utc_ms = v;
                    r.has_timestamp_utc = true;
                }
            }
            0x26 => {
                if let Some(&v) = val.first() {
                    r.leap_seconds = v;
                }
            }
            0x27 => {
                if let (Some(week), Some(tow)) = (read_u16_le(val, 0), read_u32_le(val, 2)) {
                    r.gps_week = week;
                    r.gps_tow_ms = tow;
                    r.has_gps_time = true;
                }
            }
            0x28 => {
                if let Some(v) = read_f32_le(val, 0) {
                    if v.is_finite() && v >= 0.0 {
                        r.time_unc_ms = v;
                    }
                }
            }
            0x2C => {
                if let Some(&cnt) = val.first() {
                    let count = (cnt as usize).min(MAX_DECODED_SVS);
                    let mut decoded = 0usize;
                    for i in 0..count {
                        if let Some(sv_id) = read_u16_le(val, 1 + i * 2) {
                            r.sv_used_ids[decoded] = sv_id;
                            decoded += 1;
                        } else {
                            break;
                        }
                    }
                    r.sv_used_count = decoded;
                }
            }
            _ => {}
        }
    }

    if !has_status || !has_session_id {
        return None;
    }
    r.has_lat_lon = has_lat && has_lon;
    Some(r)
}

/// Maps QMI LOC `system` + native `gnssSvId` into Android AIDL `(GnssConstellationType, svid)`.
#[inline]
pub const fn map_qmi_sv_to_android(qmi_system: u32, raw_sv_id: u16) -> (i32, i32) {
    match qmi_system {
        QMI_LOC_SV_SYSTEM_GPS => (ANDROID_CONSTELLATION_GPS, raw_sv_id as i32),
        QMI_LOC_SV_SYSTEM_SBAS => {
            let id = if raw_sv_id >= 33 && raw_sv_id <= 64 {
                (raw_sv_id as i32) + 87
            } else {
                raw_sv_id as i32
            };
            (ANDROID_CONSTELLATION_SBAS, id)
        }
        QMI_LOC_SV_SYSTEM_GLONASS => {
            let id = if raw_sv_id >= 65 && raw_sv_id <= 96 {
                (raw_sv_id - 64) as i32
            } else {
                raw_sv_id as i32
            };
            (ANDROID_CONSTELLATION_GLONASS, id)
        }
        QMI_LOC_SV_SYSTEM_QZSS => (ANDROID_CONSTELLATION_QZSS, raw_sv_id as i32),
        QMI_LOC_SV_SYSTEM_BDS | QMI_LOC_SV_SYSTEM_COMPASS => {
            let id = if raw_sv_id >= 201 && raw_sv_id <= 263 {
                (raw_sv_id - 200) as i32
            } else {
                raw_sv_id as i32
            };
            (ANDROID_CONSTELLATION_BEIDOU, id)
        }
        QMI_LOC_SV_SYSTEM_GALILEO => {
            let id = if raw_sv_id >= 301 && raw_sv_id <= 336 {
                (raw_sv_id - 300) as i32
            } else {
                raw_sv_id as i32
            };
            (ANDROID_CONSTELLATION_GALILEO, id)
        }
        QMI_LOC_SV_SYSTEM_NAVIC => {
            let id = if raw_sv_id >= 401 && raw_sv_id <= 414 {
                (raw_sv_id - 400) as i32
            } else {
                raw_sv_id as i32
            };
            (ANDROID_CONSTELLATION_IRNSS, id)
        }
        _ => (ANDROID_CONSTELLATION_UNKNOWN, raw_sv_id as i32),
    }
}

/// Derives nominal carrier frequency (Hz) from QMI LOC `gnssSignalType` bitmask (TLV `0x12`)
/// or falls back to the primary L1/E1/B1/G1 frequency of the constellation.
#[inline]
pub const fn carrier_freq_hz_from_signal_mask(constellation: i32, sig_mask: u64) -> i64 {
    // QMI LOC signal type bitmasks (L1=bit0, L2=bit1, L5=bit2, GLO G1=bit3, G2=bit4,
    // BDS B1I=bit5, B2I=bit6, B1C=bit7, B2A=bit8, GAL E1=bit9, E5A=bit10, E5B=bit11,
    // QZSS L1CA=bit12, L1S=bit13, L2C=bit14, L5=bit15, NAVIC L5=bit16).
    if (sig_mask & ((1 << 2) | (1 << 8) | (1 << 10) | (1 << 15) | (1 << 16))) != 0 {
        return 1_176_450_000; // L5 / E5a / B2a / NavIC L5
    }
    if (sig_mask & (1 << 11)) != 0 {
        return 1_207_140_000; // Galileo E5b
    }
    if (sig_mask & ((1 << 1) | (1 << 14))) != 0 {
        return 1_227_600_000; // L2 / L2C
    }
    if (sig_mask & (1 << 4)) != 0 {
        return 1_246_000_000; // GLONASS G2
    }
    match constellation {
        ANDROID_CONSTELLATION_GPS
        | ANDROID_CONSTELLATION_SBAS
        | ANDROID_CONSTELLATION_QZSS
        | ANDROID_CONSTELLATION_GALILEO => 1_575_420_000,
        ANDROID_CONSTELLATION_GLONASS => 1_602_000_000,
        ANDROID_CONSTELLATION_BEIDOU => 1_561_098_000,
        ANDROID_CONSTELLATION_IRNSS => 1_176_450_000,
        _ => 0,
    }
}

/// Decoded single satellite entry from `QMI_LOC_EVENT_GNSS_SV_INFO_IND_V02` (`0x0025`).
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct DecodedSv {
    pub raw_sv_id: u16,
    pub android_svid: i32,
    pub constellation: i32,
    pub cn0_dbhz: f32,
    pub baseband_cn0_dbhz: f32,
    pub elevation_deg: f32,
    pub azimuth_deg: f32,
    pub carrier_freq_hz: i64,
    pub sv_flags: i32,
}

#[derive(Clone, Copy, Debug)]
pub struct SvInfoReport {
    pub altitude_assumed: bool,
    pub count: usize,
    pub svs: [DecodedSv; MAX_DECODED_SVS],
}

impl Default for SvInfoReport {
    fn default() -> Self {
        Self {
            altitude_assumed: false,
            count: 0,
            svs: [DecodedSv::default(); MAX_DECODED_SVS],
        }
    }
}

/// Wire byte size of packed `qmiLocSvInfoStructT_v02` (`struct[8]` verified in `libloc_api_v02.so`):
/// `validMask(4) + system(4) + gnssSvId(2) + health(1) + svStatus(4) + svInfoMask(1) + elev(4) + azim(4) + snr(4) = 28`.
pub const QMI_LOC_SV_INFO_WIRE_BYTES: usize = 28;
/// Wire byte size of packed `struct[9]` (TLV `0x11` extended SV entry = 28B + 1B options/glonassFreq).
pub const QMI_LOC_SV_INFO_EXT_WIRE_BYTES: usize = 29;

fn parse_sv_record(rec: &[u8]) -> Option<DecodedSv> {
    if rec.len() < QMI_LOC_SV_INFO_WIRE_BYTES {
        return None;
    }
    let valid_mask = read_u32_le(rec, 0)?;
    let system = read_u32_le(rec, 4)?;
    let raw_sv_id = read_u16_le(rec, 8)?;
    let _health = rec[10];
    let sv_status = read_u32_le(rec, 11)?;
    let sv_info_mask = rec[15];
    let elevation = read_f32_le(rec, 16)?;
    let azimuth = read_f32_le(rec, 20)?;
    let snr = read_f32_le(rec, 24)?;

    let (constellation, android_svid) = map_qmi_sv_to_android(system, raw_sv_id);

    // Android IGnssCallback::GnssSvFlags:
    // bit0 = HAS_EPHEMERIS_DATA, bit1 = HAS_ALMANAC_DATA, bit2 = USED_IN_FIX, bit3 = HAS_CARRIER_FREQUENCY
    let mut sv_flags = 0i32;
    if (valid_mask & (1 << 4)) != 0 {
        if (sv_info_mask & 0x01) != 0 {
            sv_flags |= 1 << 0;
        }
        if (sv_info_mask & 0x02) != 0 {
            sv_flags |= 1 << 1;
        }
    }
    // svStatus == 3 (TRACK) indicates actively tracked; USED_IN_FIX refined with position report list
    if (valid_mask & (1 << 3)) != 0 && sv_status == 3 && snr > 0.0 {
        sv_flags |= 1 << 2;
    }
    let carrier_freq_hz = carrier_freq_hz_from_signal_mask(constellation, 0);
    if carrier_freq_hz > 0 {
        sv_flags |= 1 << 3;
    }

    Some(DecodedSv {
        raw_sv_id,
        android_svid,
        constellation,
        cn0_dbhz: if snr.is_finite() && snr >= 0.0 { snr } else { 0.0 },
        baseband_cn0_dbhz: if snr.is_finite() && snr >= 0.0 {
            (snr - 3.0).max(0.0)
        } else {
            0.0
        },
        elevation_deg: if elevation.is_finite() { elevation } else { 0.0 },
        azimuth_deg: if azimuth.is_finite() {
            azimuth.rem_euclid(360.0)
        } else {
            0.0
        },
        carrier_freq_hz,
        sv_flags,
    })
}

/// Decodes `QMI_LOC_EVENT_GNSS_SV_INFO_IND_V02` (`0x0025`).
/// Prefers SM8735 extended TLV `0x11` (up to 176 multi-constellation SVs) when present,
/// falling back to legacy TLV `0x10`, and enriches with TLV `0x12` (signal type) and TLV `0x13` (baseband C/N0).
pub fn decode_gnss_sv_info_ind(payload: &[u8]) -> Option<SvInfoReport> {
    let mut rep = SvInfoReport::default();
    let mut has_alt_assumed = false;
    let mut tlv10: Option<&[u8]> = None;
    let mut tlv11: Option<&[u8]> = None;
    let mut tlv12: Option<&[u8]> = None;
    let mut tlv13: Option<&[u8]> = None;

    for (tag, val) in QmiTlvIter::new(payload) {
        match tag {
            0x01 => {
                if let Some(&b) = val.first() {
                    rep.altitude_assumed = b != 0;
                    has_alt_assumed = true;
                }
            }
            0x10 => tlv10 = Some(val),
            0x11 => tlv11 = Some(val),
            0x12 => tlv12 = Some(val),
            0x13 => tlv13 = Some(val),
            _ => {}
        }
    }

    if !has_alt_assumed {
        return None;
    }

    let (src_opt, stride) = if tlv11.is_some() {
        (tlv11, QMI_LOC_SV_INFO_EXT_WIRE_BYTES)
    } else {
        (tlv10, QMI_LOC_SV_INFO_WIRE_BYTES)
    };

    if let Some(sv_bytes) = src_opt {
        if let Some(&cnt_u8) = sv_bytes.first() {
            let count = (cnt_u8 as usize).min(MAX_DECODED_SVS);
            let mut decoded = 0usize;
            for i in 0..count {
                let off = 1 + i * stride;
                let Some(rec) = sv_bytes.get(off..off + QMI_LOC_SV_INFO_WIRE_BYTES) else {
                    break;
                };
                if let Some(sv) = parse_sv_record(rec) {
                    rep.svs[decoded] = sv;
                    decoded += 1;
                }
            }
            rep.count = decoded;
        }
    }

    if let Some(sig_bytes) = tlv12 {
        if let Some(&cnt_u8) = sig_bytes.first() {
            let count = (cnt_u8 as usize).min(rep.count);
            for i in 0..count {
                if let Some(mask) = read_u64_le(sig_bytes, 1 + i * 8) {
                    let freq = carrier_freq_hz_from_signal_mask(rep.svs[i].constellation, mask);
                    if freq > 0 {
                        rep.svs[i].carrier_freq_hz = freq;
                        rep.svs[i].sv_flags |= 1 << 3;
                    }
                }
            }
        }
    }

    if let Some(bb_bytes) = tlv13 {
        if let Some(&cnt_u8) = bb_bytes.first() {
            let count = (cnt_u8 as usize).min(rep.count);
            for i in 0..count {
                if let Some(bb) = read_f32_le(bb_bytes, 1 + i * 4) {
                    if bb.is_finite() && bb >= 0.0 {
                        rep.svs[i].baseband_cn0_dbhz = bb;
                    }
                }
            }
        }
    }

    Some(rep)
}

/// Decodes `QMI_LOC_EVENT_NMEA_IND_V02` (`0x0026`), returning the longest valid UTF-8 NMEA slice.
pub fn decode_nmea_ind(payload: &[u8]) -> Option<&str> {
    let mut primary: Option<&str> = None;
    let mut extended: Option<&str> = None;
    for (tag, val) in QmiTlvIter::new(payload) {
        let trimmed = match val.iter().position(|&b| b == 0) {
            Some(z) => &val[..z],
            None => val,
        };
        if let Ok(s) = core::str::from_utf8(trimmed) {
            match tag {
                0x01 if !s.is_empty() => primary = Some(s),
                0x10 if !s.is_empty() => extended = Some(s),
                _ => {}
            }
        }
    }
    extended.or(primary)
}

/// Decodes `QMI_LOC_EVENT_ENGINE_STATE_IND_V02` (`0x002B`) -> `1=ON, 2=OFF`.
pub fn decode_engine_state_ind(payload: &[u8]) -> Option<u32> {
    find_tlv(payload, 0x01).and_then(|v| read_u32_le(v, 0))
}

/// Decodes `QMI_LOC_EVENT_FIX_SESSION_STATE_IND_V02` (`0x002C`) -> `(sessionState, sessionId)`.
pub fn decode_fix_session_state_ind(payload: &[u8]) -> Option<(u32, u8)> {
    let st = find_tlv(payload, 0x01).and_then(|v| read_u32_le(v, 0))?;
    let sid = find_tlv(payload, 0x10)
        .and_then(|v| v.first().copied())
        .unwrap_or(0);
    Some((st, sid))
}

/// Decodes `QMI_LOC_EVENT_LOCATION_SERVER_CONNECTION_REQ_IND_V02` (`0x0031`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServerConnReq {
    pub conn_handle: u32,
    pub request_type: u32,
    pub wwan_type: u32,
}

pub fn decode_loc_server_conn_req_ind(payload: &[u8]) -> Option<ServerConnReq> {
    let conn_handle = find_tlv(payload, 0x01).and_then(|v| read_u32_le(v, 0))?;
    let request_type = find_tlv(payload, 0x02).and_then(|v| read_u32_le(v, 0))?;
    let wwan_type = find_tlv(payload, 0x03).and_then(|v| read_u32_le(v, 0))?;
    Some(ServerConnReq {
        conn_handle,
        request_type,
        wwan_type,
    })
}

/// Decodes `QMI_LOC_GET_ENGINE_LOCK_IND_V02` (`0x003B`) -> `(status, lock_type)`.
pub fn decode_get_engine_lock_ind(payload: &[u8]) -> Option<(u32, u32)> {
    let status = find_tlv(payload, 0x01).and_then(|v| read_u32_le(v, 0))?;
    let lock = find_tlv(payload, 0x10)
        .and_then(|v| read_u32_le(v, 0))
        .unwrap_or(1);
    Some((status, lock))
}

/// Decodes `QMI_LOC_QUERY_GNSS_ENERGY_CONSUMED_IND_V02` (`0x00CC`) -> energy in 0.1 mJ units.
pub fn decode_energy_consumed_ind(payload: &[u8]) -> Option<(u64, u64)> {
    let total_0p1_mj = find_tlv(payload, 0x01).and_then(|v| read_u64_le(v, 0))?;
    let since_last_0p1_mj = find_tlv(payload, 0x02)
        .and_then(|v| read_u64_le(v, 0))
        .unwrap_or(0);
    Some((total_0p1_mj, since_last_0p1_mj))
}

/// Decoded single satellite raw measurement from `QMI_LOC_EVENT_GNSS_MEASUREMENT_REPORT_IND_V02` (`0x0086`).
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct DecodedMeasurement {
    pub svid: i32,
    pub constellation: i32,
    pub state: i32,
    pub received_sv_time_ns: i64,
    pub received_sv_time_unc_ns: i64,
    pub cn0_dbhz: f64,
    pub pseudorange_rate_mps: f64,
    pub pseudorange_rate_unc_mps: f64,
    pub adr_state: i32,
    pub adr_m: f64,
    pub adr_unc_m: f64,
    pub carrier_freq_hz: f64,
    pub multipath: i32,
}

#[derive(Clone, Copy, Debug)]
pub struct MeasurementReport {
    pub seq_num: u8,
    pub max_message_num: u8,
    pub system: u32,
    pub has_leap_second: bool,
    pub leap_second: i32,
    pub time_ns: i64,
    pub full_bias_ns: i64,
    pub bias_ns: f64,
    pub bias_unc_ns: f64,
    pub drift_nsps: f64,
    pub drift_unc_nsps: f64,
    pub hw_clock_discontinuity_count: i32,
    pub count: usize,
    pub items: [DecodedMeasurement; MAX_DECODED_MEASUREMENTS],
}

impl Default for MeasurementReport {
    fn default() -> Self {
        Self {
            seq_num: 0,
            max_message_num: 0,
            system: 0,
            has_leap_second: false,
            leap_second: 0,
            time_ns: 0,
            full_bias_ns: 0,
            bias_ns: 0.0,
            bias_unc_ns: 0.0,
            drift_nsps: 0.0,
            drift_unc_nsps: 0.0,
            hw_clock_discontinuity_count: 0,
            count: 0,
            items: [DecodedMeasurement::default(); MAX_DECODED_MEASUREMENTS],
        }
    }
}

/// Wire size of packed `struct[66]` (`qmiLocSVMeasurementStructT_v02` in SM8735 `libloc_api_v02.so`):
/// `svId(2) + gloFreqIdx(1) + svStatus(4) + svTimeMs(2?->actually validMask/status) ...`:
/// Verified from `struct[66]` IDL fields:
/// `2+1+4+2+1+1+8+8+2+2+4 + struct[65](4+4+4+4+4+1+4=25) + 1+4+4+4+8+1+4+4 = 90` bytes packed!
pub const QMI_LOC_SV_MEAS_WIRE_BYTES: usize = 90;

#[inline]
const fn map_meas_system_to_qmi_sv_system(meas_sys: u32) -> u32 {
    match meas_sys {
        0 => QMI_LOC_SV_SYSTEM_GPS,
        1 => QMI_LOC_SV_SYSTEM_GLONASS,
        2 => QMI_LOC_SV_SYSTEM_BDS,
        3 => QMI_LOC_SV_SYSTEM_GALILEO,
        4 => QMI_LOC_SV_SYSTEM_QZSS,
        5 => QMI_LOC_SV_SYSTEM_NAVIC,
        _ => 0,
    }
}

fn parse_sv_meas_record(rec: &[u8], qmi_sv_system: u32) -> Option<DecodedMeasurement> {
    if rec.len() < QMI_LOC_SV_MEAS_WIRE_BYTES {
        return None;
    }
    let raw_sv_id = read_u16_le(rec, 0)?;
    let _glo_freq_idx = rec[2];
    let meas_status = read_u32_le(rec, 3)?;
    let cno_0p1 = read_u16_le(rec, 7)?;
    let _glo_int_ms = rec[9];
    let multipath_raw = rec[10];
    let _sv_time_ms = read_u64_le(rec, 11)?;
    let sv_time_sub_ms_ns = read_u64_le(rec, 19)?;
    // struct[65] starts at offset 35: svTimeMs(u32), svTimeSubMs(f32), svTimeUncMs(f32),
    // dopplerShiftMps(f32), dopplerShiftUncMps(f32), reserved(u8), adrUncM(f32)
    let sv_time_ms_f = read_u32_le(rec, 35)?;
    let sv_time_sub_ms = read_f32_le(rec, 39)?;
    let sv_time_unc_ms = read_f32_le(rec, 43)?;
    let doppler_mps = read_f32_le(rec, 47)?;
    let doppler_unc_mps = read_f32_le(rec, 51)?;
    let adr_valid = rec[60];
    let adr_m = read_f32_le(rec, 61)?;
    let adr_unc_m = read_f32_le(rec, 65)?;

    let (constellation, android_svid) = map_qmi_sv_to_android(qmi_sv_system, raw_sv_id);
    let freq_hz = carrier_freq_hz_from_signal_mask(constellation, 0) as f64;

    let mut received_sv_time_ns = (sv_time_ms_f as i64).saturating_mul(1_000_000);
    if sv_time_sub_ms.is_finite() && sv_time_sub_ms >= 0.0 && sv_time_sub_ms < 2.0 {
        received_sv_time_ns =
            received_sv_time_ns.saturating_add((sv_time_sub_ms as f64 * 1_000_000.0) as i64);
    } else if sv_time_sub_ms_ns < 1_000_000 {
        received_sv_time_ns = received_sv_time_ns.saturating_add(sv_time_sub_ms_ns as i64);
    }

    let unc_ns = if sv_time_unc_ms.is_finite() && sv_time_unc_ms >= 0.0 {
        (sv_time_unc_ms as f64 * 1_000_000.0) as i64
    } else {
        1_000
    };

    // Map QMI measurement status bits to Android GnssMeasurement STATE_* bitmask.
    let mut state = 0i32;
    if (meas_status & 0x01) != 0 {
        state |= 1 << 0; // STATE_CODE_LOCK
    }
    if (meas_status & 0x02) != 0 {
        state |= 1 << 1; // STATE_BIT_SYNC
    }
    if (meas_status & 0x04) != 0 {
        state |= 1 << 2; // STATE_SUBFRAME_SYNC
    }
    if (meas_status & 0x08) != 0 {
        state |= 1 << 3; // STATE_TOW_DECODED
    }
    if (meas_status & 0x10) != 0 {
        state |= 1 << 4; // STATE_MSEC_AMBIGUOUS
    }

    let multipath = match multipath_raw {
        1 => 1, // PRESENT
        2 => 2, // NOT_PRESENT
        _ => 0, // UNKNOWN
    };

    Some(DecodedMeasurement {
        svid: android_svid,
        constellation,
        state,
        received_sv_time_ns,
        received_sv_time_unc_ns: unc_ns.max(1),
        cn0_dbhz: (cno_0p1 as f64) * 0.1,
        pseudorange_rate_mps: if doppler_mps.is_finite() {
            -(doppler_mps as f64)
        } else {
            0.0
        },
        pseudorange_rate_unc_mps: if doppler_unc_mps.is_finite() && doppler_unc_mps > 0.0 {
            doppler_unc_mps as f64
        } else {
            1.0
        },
        adr_state: if adr_valid != 0 { 1 } else { 0 },
        adr_m: if adr_m.is_finite() { adr_m as f64 } else { 0.0 },
        adr_unc_m: if adr_unc_m.is_finite() && adr_unc_m >= 0.0 {
            adr_unc_m as f64
        } else {
            0.0
        },
        carrier_freq_hz: freq_hz,
        multipath,
    })
}

/// Decodes `QMI_LOC_EVENT_GNSS_MEASUREMENT_REPORT_IND_V02` (`0x0086`).
pub fn decode_gnss_measurement_report_ind(payload: &[u8]) -> Option<MeasurementReport> {
    let mut rep = MeasurementReport::default();
    let mut has_seq = false;
    let mut has_max = false;
    let mut has_sys = false;
    let mut tlv1b: Option<&[u8]> = None;
    let mut tlv2e: Option<&[u8]> = None;
    let mut tlv1d: Option<&[u8]> = None;

    for (tag, val) in QmiTlvIter::new(payload) {
        match tag {
            0x01 => {
                if let Some(&v) = val.first() {
                    rep.seq_num = v;
                    has_seq = true;
                }
            }
            0x02 => {
                if let Some(&v) = val.first() {
                    rep.max_message_num = v;
                    has_max = true;
                }
            }
            0x03 => {
                if let Some(v) = read_u32_le(val, 0) {
                    rep.system = v;
                    has_sys = true;
                }
            }
            0x10 => {
                // struct[59]: clockDrift(f32), clockDriftUnc(f32), sourceOfFreq(u32)
                if let (Some(d), Some(du)) = (read_f32_le(val, 0), read_f32_le(val, 4)) {
                    if d.is_finite() {
                        rep.drift_nsps = d as f64;
                    }
                    if du.is_finite() && du >= 0.0 {
                        rep.drift_unc_nsps = du as f64;
                    }
                }
            }
            0x11 => {
                if let Some(&ls) = val.first() {
                    rep.leap_second = ls as i32;
                    rep.has_leap_second = true;
                }
            }
            0x18 => {
                // struct[62] GPS system time: validMask(u32), week(u16), towMs(u32), bias(f32), uncMs(f32)
                if let (Some(week), Some(tow_ms), Some(bias_ms), Some(unc_ms)) = (
                    read_u16_le(val, 4),
                    read_u32_le(val, 6),
                    read_f32_le(val, 10),
                    read_f32_le(val, 14),
                ) {
                    const NS_PER_WEEK: i64 = 604_800_000_000_000;
                    let gps_ns = (week as i64)
                        .saturating_mul(NS_PER_WEEK)
                        .saturating_add((tow_ms as i64).saturating_mul(1_000_000));
                    rep.time_ns = gps_ns;
                    if bias_ms.is_finite() {
                        rep.bias_ns = (bias_ms as f64) * 1_000_000.0;
                    }
                    if unc_ms.is_finite() && unc_ms >= 0.0 {
                        rep.bias_unc_ns = (unc_ms as f64) * 1_000_000.0;
                    }
                }
            }
            0x1A => {
                // struct[64] receiver clock: validMask(u32), timeSrc(u8), fullBias/rcvrTime(u64), discCount(u32)
                if let (Some(fb), Some(dc)) = (read_u64_le(val, 5), read_u32_le(val, 13)) {
                    rep.full_bias_ns = fb as i64;
                    rep.hw_clock_discontinuity_count = dc as i32;
                }
            }
            0x1B => tlv1b = Some(val),
            0x1D => tlv1d = Some(val),
            0x2E => tlv2e = Some(val),
            _ => {}
        }
    }

    if !has_seq || !has_max || !has_sys {
        return None;
    }

    let qmi_sv_sys = map_meas_system_to_qmi_sv_system(rep.system);
    for blob in [tlv1b, tlv2e].into_iter().flatten() {
        if let Some(&cnt_u8) = blob.first() {
            let cnt = cnt_u8 as usize;
            for i in 0..cnt {
                if rep.count >= MAX_DECODED_MEASUREMENTS {
                    break;
                }
                let off = 1 + i * QMI_LOC_SV_MEAS_WIRE_BYTES;
                let Some(rec) = blob.get(off..off + QMI_LOC_SV_MEAS_WIRE_BYTES) else {
                    break;
                };
                if let Some(m) = parse_sv_meas_record(rec, qmi_sv_sys) {
                    rep.items[rep.count] = m;
                    rep.count += 1;
                }
            }
        }
    }

    if let Some(freqs) = tlv1d {
        if let Some(&cnt_u8) = freqs.first() {
            let cnt = (cnt_u8 as usize).min(rep.count);
            for i in 0..cnt {
                if let Some(hz) = read_f32_le(freqs, 1 + i * 4) {
                    if hz.is_finite() && hz > 1e8 {
                        rep.items[i].carrier_freq_hz = hz as f64;
                    }
                }
            }
        }
    }

    Some(rep)
}
