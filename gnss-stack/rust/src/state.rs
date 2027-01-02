// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! GNSS HAL session state machine, single-pass `/vendor/etc/gps.conf` parser,
//! and flat `#[repr(C)]` POD snapshots shared across the Rust -> C++ AIDL V4 seam.

use crate::qmi_loc::{
    DecodedMeasurement, DecodedSv, MeasurementReport, PositionReport, SvInfoReport,
    ANDROID_CONSTELLATION_BEIDOU, ANDROID_CONSTELLATION_GALILEO, ANDROID_CONSTELLATION_GLONASS,
    ANDROID_CONSTELLATION_GPS, ANDROID_CONSTELLATION_IRNSS, ANDROID_CONSTELLATION_QZSS,
    MAX_DECODED_MEASUREMENTS, MAX_DECODED_SVS, QMI_LOC_ACCURACY_HIGH, QMI_LOC_ACCURACY_LOW,
    QMI_LOC_ACCURACY_MED, QMI_LOC_EVENT_MASK_ENGINE_LOCK_STATE, QMI_LOC_EVENT_MASK_ENGINE_STATE,
    QMI_LOC_EVENT_MASK_FIX_SESSION_STATE, QMI_LOC_EVENT_MASK_GNSS_MEASUREMENT_REPORT,
    QMI_LOC_EVENT_MASK_GNSS_SV_INFO, QMI_LOC_EVENT_MASK_INJECT_POSITION_REQ,
    QMI_LOC_EVENT_MASK_INJECT_PREDICTED_ORBITS_REQ, QMI_LOC_EVENT_MASK_INJECT_TIME_REQ,
    QMI_LOC_EVENT_MASK_LOCATION_SERVER_CONN_REQ, QMI_LOC_EVENT_MASK_NMEA,
    QMI_LOC_EVENT_MASK_POSITION_REPORT, QMI_LOC_FIX_RECURRENCE_PERIODIC,
    QMI_LOC_FIX_RECURRENCE_SINGLE, QMI_LOC_INTERMEDIATE_REPORT_OFF,
    QMI_LOC_INTERMEDIATE_REPORT_ON, QMI_LOC_OPER_MODE_MSA, QMI_LOC_OPER_MODE_MSB,
    QMI_LOC_OPER_MODE_STANDALONE, StartParams,
};
use crate::simd_gnss::{
    nmea_validate_sentence, sv_batch_process_neon, SvBatchSoa, SvBatchStats, SIMD_MAX_SVS,
};

pub const GPS_CONF_PATH: &str = "/vendor/etc/gps.conf";
pub const MAX_POD_SVS: usize = MAX_DECODED_SVS;
pub const MAX_POD_MEASUREMENTS: usize = MAX_DECODED_MEASUREMENTS;
pub const MAX_POD_NMEA_BYTES: usize = 512;
pub const MAX_BLOCKLIST_ENTRIES: usize = 128;

// Android IGnssCallback::CAPABILITY_* flags (AIDL V4)
pub const CAP_SCHEDULING: i32 = 1 << 0;
pub const CAP_MSB: i32 = 1 << 1;
pub const CAP_MSA: i32 = 1 << 2;
pub const CAP_SINGLE_SHOT: i32 = 1 << 3;
pub const CAP_ON_DEMAND_TIME: i32 = 1 << 4;
pub const CAP_MEASUREMENTS: i32 = 1 << 6;
pub const CAP_LOW_POWER_MODE: i32 = 1 << 8;
pub const CAP_SATELLITE_BLOCKLIST: i32 = 1 << 9;
pub const CAP_ACCUMULATED_DELTA_RANGE: i32 = 1 << 15;

// Android GnssLocation::HAS_* flags (AIDL V4)
pub const LOC_HAS_LAT_LONG: i32 = 0x0001;
pub const LOC_HAS_ALTITUDE: i32 = 0x0002;
pub const LOC_HAS_SPEED: i32 = 0x0004;
pub const LOC_HAS_BEARING: i32 = 0x0008;
pub const LOC_HAS_HORIZONTAL_ACCURACY: i32 = 0x0010;
pub const LOC_HAS_VERTICAL_ACCURACY: i32 = 0x0020;
pub const LOC_HAS_SPEED_ACCURACY: i32 = 0x0040;
pub const LOC_HAS_BEARING_ACCURACY: i32 = 0x0080;

// Android ElapsedRealtime::HAS_* flags
pub const ELAPSED_HAS_TIMESTAMP_NS: i32 = 1 << 0;
pub const ELAPSED_HAS_TIME_UNCERTAINTY_NS: i32 = 1 << 1;

// Android IGnssCallback::GnssStatusValue
pub const GNSS_STATUS_NONE: i32 = 0;
pub const GNSS_STATUS_SESSION_BEGIN: i32 = 1;
pub const GNSS_STATUS_SESSION_END: i32 = 2;
pub const GNSS_STATUS_ENGINE_ON: i32 = 3;
pub const GNSS_STATUS_ENGINE_OFF: i32 = 4;

// ---------------------------------------------------------------------------
// Flat `#[repr(C)]` POD Snapshots (ABI-locked with `yasvara_gnss_ffi.h`)
// ---------------------------------------------------------------------------

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct GnssLocationPod {
    pub gnss_location_flags: i32,
    pub elapsed_realtime_flags: i32,
    pub latitude_deg: f64,
    pub longitude_deg: f64,
    pub altitude_m: f64,
    pub speed_mps: f64,
    pub bearing_deg: f64,
    pub horizontal_accuracy_m: f64,
    pub vertical_accuracy_m: f64,
    pub speed_accuracy_mps: f64,
    pub bearing_accuracy_deg: f64,
    pub timestamp_ms: i64,
    pub elapsed_realtime_ns: i64,
    pub elapsed_realtime_unc_ns: f64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct GnssSvInfoPod {
    pub svid: i32,
    pub constellation: i32,
    pub cn0_dbhz: f32,
    pub baseband_cn0_dbhz: f32,
    pub elevation_deg: f32,
    pub azimuth_deg: f32,
    pub carrier_freq_hz: i64,
    pub sv_flags: i32,
    pub _pad: i32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct GnssSvListPod {
    pub count: u32,
    pub used_in_fix_count: u32,
    pub constellation_mask: u32,
    pub _pad: u32,
    pub mean_cn0_dbhz: f32,
    pub max_cn0_dbhz: f32,
    pub svs: [GnssSvInfoPod; MAX_POD_SVS],
}

impl Default for GnssSvListPod {
    fn default() -> Self {
        Self {
            count: 0,
            used_in_fix_count: 0,
            constellation_mask: 0,
            _pad: 0,
            mean_cn0_dbhz: 0.0,
            max_cn0_dbhz: 0.0,
            svs: [GnssSvInfoPod::default(); MAX_POD_SVS],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GnssCapabilitiesPod {
    pub capabilities_mask: i32,
    pub year_of_hw: i32,
    pub power_capabilities_mask: i32,
    pub _pad: i32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct GnssPowerStatsPod {
    pub elapsed_realtime_flags: i32,
    pub _pad: i32,
    pub elapsed_realtime_ns: i64,
    pub elapsed_realtime_unc_ns: f64,
    pub total_energy_mj: f64,
    pub singleband_tracking_mj: f64,
    pub multiband_tracking_mj: f64,
    pub singleband_acquisition_mj: f64,
    pub multiband_acquisition_mj: f64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct GnssMeasurementPod {
    pub flags: i32,
    pub svid: i32,
    pub constellation: i32,
    pub state: i32,
    pub adr_state: i32,
    pub multipath: i32,
    pub received_sv_time_ns: i64,
    pub received_sv_time_unc_ns: i64,
    pub carrier_freq_hz: f64,
    pub cn0_dbhz: f64,
    pub baseband_cn0_dbhz: f64,
    pub pseudorange_rate_mps: f64,
    pub pseudorange_rate_unc_mps: f64,
    pub adr_m: f64,
    pub adr_unc_m: f64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct GnssDataPod {
    pub clock_flags: i32,
    pub leap_second: i32,
    pub hw_clock_discontinuity_count: i32,
    pub elapsed_realtime_flags: i32,
    pub time_ns: i64,
    pub full_bias_ns: i64,
    pub bias_ns: f64,
    pub bias_unc_ns: f64,
    pub drift_nsps: f64,
    pub drift_unc_nsps: f64,
    pub elapsed_realtime_ns: i64,
    pub elapsed_realtime_unc_ns: f64,
    pub is_full_tracking: u8,
    pub _pad: [u8; 3],
    pub measurement_count: u32,
    pub measurements: [GnssMeasurementPod; MAX_POD_MEASUREMENTS],
}

impl Default for GnssDataPod {
    fn default() -> Self {
        Self {
            clock_flags: 0,
            leap_second: 0,
            hw_clock_discontinuity_count: 0,
            elapsed_realtime_flags: 0,
            time_ns: 0,
            full_bias_ns: 0,
            bias_ns: 0.0,
            bias_unc_ns: 0.0,
            drift_nsps: 0.0,
            drift_unc_nsps: 0.0,
            elapsed_realtime_ns: 0,
            elapsed_realtime_unc_ns: 0.0,
            is_full_tracking: 0,
            _pad: [0; 3],
            measurement_count: 0,
            measurements: [GnssMeasurementPod::default(); MAX_POD_MEASUREMENTS],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct GnssDebugSnapshotPod {
    pub has_position: u8,
    pub _pad0: [u8; 3],
    pub sv_count: u32,
    pub latitude_deg: f64,
    pub longitude_deg: f64,
    pub altitude_m: f32,
    pub speed_mps: f32,
    pub bearing_deg: f32,
    pub age_seconds: f32,
    pub horizontal_accuracy_m: f64,
    pub vertical_accuracy_m: f64,
    pub speed_accuracy_mps: f64,
    pub bearing_accuracy_deg: f64,
    pub time_estimate_ms: i64,
    pub time_uncertainty_ns: f32,
    pub freq_uncertainty_nsps: f32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GnssPositionModePod {
    pub mode: i32,
    pub recurrence: i32,
    pub min_interval_ms: i32,
    pub preferred_accuracy_m: i32,
    pub preferred_time_ms: i32,
    pub low_power_mode: u8,
    pub _pad: [u8; 3],
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BlocklistedSourcePod {
    pub constellation: i32,
    pub svid: i32,
}

// ---------------------------------------------------------------------------
// Single-Pass `/vendor/etc/gps.conf` Parser
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GpsConfig {
    pub capabilities_mask: u32,
    pub supl_ver: u32,
    pub supl_mode: u32,
    pub supl_es: bool,
    pub use_emergency_pdn: bool,
    pub lpp_profile: u32,
    pub glonass_pos_protocol: u32,
    pub intermediate_pos: bool,
    pub accuracy_thres_m: u32,
    pub datum_type: u32,
    pub ap_timestamp_uncertainty_ms: u32,
    pub supl_host: String,
    pub supl_port: u16,
    pub ntp_server: String,
    pub nmea_report_rate_nhz: bool,
}

impl Default for GpsConfig {
    fn default() -> Self {
        Self {
            capabilities_mask: 0x17,
            supl_ver: 0x20004,
            supl_mode: 1,
            supl_es: false,
            use_emergency_pdn: false,
            lpp_profile: 0x1,
            glonass_pos_protocol: 0xF,
            intermediate_pos: false,
            accuracy_thres_m: 70,
            datum_type: 0,
            ap_timestamp_uncertainty_ms: 10,
            supl_host: String::new(),
            supl_port: 7275,
            ntp_server: String::new(),
            nmea_report_rate_nhz: true,
        }
    }
}

fn parse_u32_auto(s: &str) -> Option<u32> {
    let t = s.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).ok()
    } else {
        t.parse::<u32>().ok()
    }
}

/// Parses `/vendor/etc/gps.conf` text in a single linear pass over lines.
pub fn parse_gps_conf(text: &str) -> GpsConfig {
    let mut cfg = GpsConfig::default();

    for raw_line in text.lines() {
        let line = match raw_line.find('#') {
            Some(pos) => &raw_line[..pos],
            None => raw_line,
        }
        .trim();
        if line.is_empty() {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        if val.is_empty() {
            continue;
        }

        match key {
            "CAPABILITIES" => {
                if let Some(n) = parse_u32_auto(val) {
                    cfg.capabilities_mask = n;
                }
            }
            "SUPL_VER" => {
                if let Some(n) = parse_u32_auto(val) {
                    cfg.supl_ver = n;
                }
            }
            "SUPL_MODE" => {
                if let Some(n) = parse_u32_auto(val) {
                    cfg.supl_mode = n;
                }
            }
            "SUPL_ES" => {
                if let Some(n) = parse_u32_auto(val) {
                    cfg.supl_es = n != 0;
                }
            }
            "USE_EMERGENCY_PDN_FOR_EMERGENCY_SUPL" => {
                if let Some(n) = parse_u32_auto(val) {
                    cfg.use_emergency_pdn = n != 0;
                }
            }
            "LPP_PROFILE" => {
                if let Some(n) = parse_u32_auto(val) {
                    cfg.lpp_profile = n;
                }
            }
            "A_GLONASS_POS_PROTOCOL_SELECT" => {
                if let Some(n) = parse_u32_auto(val) {
                    cfg.glonass_pos_protocol = n;
                }
            }
            "INTERMEDIATE_POS" => {
                if let Some(n) = parse_u32_auto(val) {
                    cfg.intermediate_pos = n != 0;
                }
            }
            "ACCURACY_THRES" => {
                if let Some(n) = parse_u32_auto(val) {
                    cfg.accuracy_thres_m = n;
                }
            }
            "DATUM_TYPE" => {
                if let Some(n) = parse_u32_auto(val) {
                    cfg.datum_type = n;
                }
            }
            "AP_TIMESTAMP_UNCERTAINTY" => {
                if let Some(n) = parse_u32_auto(val) {
                    cfg.ap_timestamp_uncertainty_ms = n;
                }
            }
            "SUPL_HOST" => {
                cfg.supl_host.clear();
                cfg.supl_host.push_str(val);
            }
            "SUPL_PORT" => {
                if let Some(n) = parse_u32_auto(val) {
                    if n <= u16::MAX as u32 {
                        cfg.supl_port = n as u16;
                    }
                }
            }
            "NTP_SERVER" => {
                if cfg.ntp_server.is_empty() {
                    cfg.ntp_server.push_str(val);
                }
            }
            "NMEA_REPORT_RATE" => {
                cfg.nmea_report_rate_nhz = !val.eq_ignore_ascii_case("1HZ");
            }
            _ => {}
        }
    }

    cfg
}

pub fn load_gps_conf(path: &str) -> GpsConfig {
    match std::fs::read_to_string(path) {
        Ok(text) => parse_gps_conf(&text),
        Err(_) => GpsConfig::default(),
    }
}

// ---------------------------------------------------------------------------
// GNSS Session State Machine & Conversion Helpers
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct GnssSessionState {
    pub config: GpsConfig,
    pub tracking_active: bool,
    pub sv_status_active: bool,
    pub nmea_active: bool,
    pub measurement_active: bool,
    pub measurement_full_tracking: bool,
    pub measurement_interval_ms: i32,
    pub session_id: u8,
    pub position_mode: GnssPositionModePod,
    pub blocklist: Vec<BlocklistedSourcePod>,
    pub nfw_proxy_apps: Vec<String>,
    pub last_location: Option<GnssLocationPod>,
    pub last_location_boot_ns: i64,
    pub last_sv_list: GnssSvListPod,
    pub last_sv_stats: SvBatchStats,
    pub last_power_stats: GnssPowerStatsPod,
    pub last_server_conn_handle: u32,
    pub last_time_estimate_ms: i64,
    pub last_time_unc_ns: f32,
    pub engine_lock_state: u32,
    pub ssr_reconnect_count: u32,
}

impl GnssSessionState {
    pub fn new(config: GpsConfig) -> Self {
        Self {
            config,
            tracking_active: false,
            sv_status_active: false,
            nmea_active: false,
            measurement_active: false,
            measurement_full_tracking: false,
            measurement_interval_ms: 1000,
            session_id: 1,
            position_mode: GnssPositionModePod {
                mode: 1,       // MS_BASED
                recurrence: 0, // PERIODIC
                min_interval_ms: 1000,
                preferred_accuracy_m: 0,
                preferred_time_ms: 0,
                low_power_mode: 0,
                _pad: [0; 3],
            },
            blocklist: Vec::new(),
            nfw_proxy_apps: Vec::new(),
            last_location: None,
            last_location_boot_ns: 0,
            last_sv_list: GnssSvListPod::default(),
            last_sv_stats: SvBatchStats::default(),
            last_power_stats: GnssPowerStatsPod::default(),
            last_server_conn_handle: 0,
            last_time_estimate_ms: 0,
            last_time_unc_ns: 10_000_000.0,
            engine_lock_state: 0,
            ssr_reconnect_count: 0,
        }
    }

    /// Computes Android AIDL V4 `IGnssCallback::CAPABILITY_*` and power capabilities.
    pub fn capabilities_pod(&self) -> GnssCapabilitiesPod {
        let mut caps = CAP_SCHEDULING
            | CAP_SINGLE_SHOT
            | CAP_ON_DEMAND_TIME
            | CAP_MEASUREMENTS
            | CAP_LOW_POWER_MODE
            | CAP_SATELLITE_BLOCKLIST
            | CAP_ACCUMULATED_DELTA_RANGE;
        if (self.config.capabilities_mask & 0x02) != 0 {
            caps |= CAP_MSB;
        }
        if (self.config.capabilities_mask & 0x04) != 0 {
            caps |= CAP_MSA;
        }
        GnssCapabilitiesPod {
            capabilities_mask: caps,
            year_of_hw: 2025, // SM8735 (Snapdragon 8s Gen 4)
            power_capabilities_mask: 0x01, // CAPABILITY_TOTAL
            _pad: 0,
        }
    }

    /// Computes the active QMI LOC `REG_EVENTS` bitmask for current subscriptions.
    pub fn desired_event_mask(&self) -> u64 {
        let mut mask = QMI_LOC_EVENT_MASK_POSITION_REPORT
            | QMI_LOC_EVENT_MASK_INJECT_TIME_REQ
            | QMI_LOC_EVENT_MASK_INJECT_PREDICTED_ORBITS_REQ
            | QMI_LOC_EVENT_MASK_INJECT_POSITION_REQ
            | QMI_LOC_EVENT_MASK_ENGINE_STATE
            | QMI_LOC_EVENT_MASK_FIX_SESSION_STATE
            | QMI_LOC_EVENT_MASK_LOCATION_SERVER_CONN_REQ
            | QMI_LOC_EVENT_MASK_ENGINE_LOCK_STATE;
        if self.sv_status_active || self.tracking_active {
            mask |= QMI_LOC_EVENT_MASK_GNSS_SV_INFO;
        }
        if self.nmea_active {
            mask |= QMI_LOC_EVENT_MASK_NMEA;
        }
        if self.measurement_active {
            mask |= QMI_LOC_EVENT_MASK_GNSS_MEASUREMENT_REPORT;
        }
        mask
    }

    /// Maps Android `PositionModeOptions` to QMI LOC `START_REQ` parameters.
    pub fn build_start_params(&self) -> StartParams {
        let recurrence = if self.position_mode.recurrence == 1 {
            QMI_LOC_FIX_RECURRENCE_SINGLE
        } else {
            QMI_LOC_FIX_RECURRENCE_PERIODIC
        };
        let accuracy_level = match self.position_mode.preferred_accuracy_m {
            0..=50 => QMI_LOC_ACCURACY_HIGH,
            51..=500 => QMI_LOC_ACCURACY_MED,
            _ => QMI_LOC_ACCURACY_LOW,
        };
        let min_interval_ms = self.position_mode.min_interval_ms.clamp(100, 3_600_000) as u32;
        let intermediate_report = if self.config.intermediate_pos {
            QMI_LOC_INTERMEDIATE_REPORT_ON
        } else {
            QMI_LOC_INTERMEDIATE_REPORT_OFF
        };
        StartParams {
            session_id: self.session_id,
            recurrence,
            accuracy_level,
            intermediate_report,
            min_interval_ms,
            low_power_mode: self.position_mode.low_power_mode != 0,
        }
    }

    /// Maps Android `IGnss::GnssPositionMode` to QMI LOC `SET_OPERATION_MODE` enum.
    pub fn operation_mode_qmi(&self) -> u32 {
        match self.position_mode.mode {
            0 => QMI_LOC_OPER_MODE_STANDALONE,
            2 => QMI_LOC_OPER_MODE_MSA,
            _ => QMI_LOC_OPER_MODE_MSB,
        }
    }

    /// Returns true if `(constellation, svid)` is blocked by the user blocklist.
    #[inline]
    pub fn is_sv_blocklisted(&self, constellation: i32, svid: i32) -> bool {
        self.blocklist.iter().any(|b| {
            b.constellation == constellation && (b.svid == 0 || b.svid == svid)
        })
    }

    /// Converts a decoded QMI LOC `PositionReport` to `GnssLocationPod` and updates state.
    pub fn apply_position_report(
        &mut self,
        rep: &PositionReport,
        boot_ns: i64,
        realtime_ms: i64,
    ) -> Option<GnssLocationPod> {
        if !rep.has_lat_lon {
            return None;
        }
        // Filter intermediate positions if accuracy threshold is configured.
        if rep.session_status == 1
            && self.config.accuracy_thres_m > 0
            && rep.has_hor_unc
            && rep.hor_unc_circular_m > self.config.accuracy_thres_m as f32
        {
            return None;
        }

        let mut flags = LOC_HAS_LAT_LONG;
        if rep.has_altitude {
            flags |= LOC_HAS_ALTITUDE;
        }
        if rep.has_speed {
            flags |= LOC_HAS_SPEED;
        }
        if rep.has_heading {
            flags |= LOC_HAS_BEARING;
        }
        if rep.has_hor_unc {
            flags |= LOC_HAS_HORIZONTAL_ACCURACY;
        }
        if rep.has_vert_unc {
            flags |= LOC_HAS_VERTICAL_ACCURACY;
        }
        if rep.has_speed_unc {
            flags |= LOC_HAS_SPEED_ACCURACY;
        }
        if rep.has_heading_unc {
            flags |= LOC_HAS_BEARING_ACCURACY;
        }

        let ts_ms = if rep.has_timestamp_utc && rep.timestamp_utc_ms > 0 {
            rep.timestamp_utc_ms as i64
        } else {
            realtime_ms
        };
        let time_unc_ns = if rep.time_unc_ms > 0.0 {
            (rep.time_unc_ms as f64) * 1_000_000.0
        } else {
            (self.config.ap_timestamp_uncertainty_ms as f64) * 1_000_000.0
        };

        let pod = GnssLocationPod {
            gnss_location_flags: flags,
            elapsed_realtime_flags: ELAPSED_HAS_TIMESTAMP_NS | ELAPSED_HAS_TIME_UNCERTAINTY_NS,
            latitude_deg: rep.latitude_deg,
            longitude_deg: rep.longitude_deg,
            altitude_m: rep.altitude_ellipsoid_m as f64,
            speed_mps: rep.speed_horizontal_mps as f64,
            bearing_deg: rep.heading_deg as f64,
            horizontal_accuracy_m: rep.hor_unc_circular_m as f64,
            vertical_accuracy_m: rep.vert_unc_m as f64,
            speed_accuracy_mps: rep.speed_unc_mps as f64,
            bearing_accuracy_deg: rep.heading_unc_deg as f64,
            timestamp_ms: ts_ms,
            elapsed_realtime_ns: boot_ns,
            elapsed_realtime_unc_ns: time_unc_ns,
        };

        self.last_location = Some(pod);
        self.last_location_boot_ns = boot_ns;
        self.last_time_estimate_ms = ts_ms;
        self.last_time_unc_ns = time_unc_ns as f32;
        Some(pod)
    }

    /// Processes a decoded QMI LOC `SvInfoReport` through the NEON batch SV pipeline,
    /// applying blocklist filtering and packing into `GnssSvListPod`.
    pub fn apply_sv_info_report(&mut self, rep: &SvInfoReport) -> GnssSvListPod {
        let mut soa = SvBatchSoa::default();
        let mut out = GnssSvListPod::default();
        let mut out_idx = 0usize;

        for sv in &rep.svs[..rep.count.min(MAX_DECODED_SVS)] {
            if out_idx >= SIMD_MAX_SVS {
                break;
            }
            let mut flags = sv.sv_flags;
            if self.is_sv_blocklisted(sv.constellation, sv.android_svid) {
                flags &= !(1 << 2); // Clear USED_IN_FIX for blocklisted SV
            }
            soa.cn0_dbhz[out_idx] = sv.cn0_dbhz;
            soa.elevation_deg[out_idx] = sv.elevation_deg;
            soa.azimuth_deg[out_idx] = sv.azimuth_deg;
            soa.constellation[out_idx] = sv.constellation.clamp(0, 31) as u8;
            soa.flags[out_idx] = (flags & 0xFF) as u8;
            out.svs[out_idx] = decoded_sv_to_pod(sv, flags);
            out_idx += 1;
        }
        soa.count = out_idx;

        let stats = sv_batch_process_neon(&soa, 0.0);
        out.count = stats.total_count;
        out.used_in_fix_count = stats.used_in_fix_count;
        out.constellation_mask = stats.constellation_mask;
        out.mean_cn0_dbhz = stats.mean_cn0_dbhz;
        out.max_cn0_dbhz = stats.max_cn0_dbhz;

        self.last_sv_stats = stats;
        self.last_sv_list = out;
        out
    }

    /// Validates an incoming NMEA sentence using NEON XOR checksum validation.
    pub fn filter_nmea<'a>(&self, nmea: &'a str) -> Option<&'a str> {
        if !self.nmea_active || nmea.is_empty() || nmea.len() >= MAX_POD_NMEA_BYTES {
            return None;
        }
        if nmea_validate_sentence(nmea.as_bytes()).is_some() {
            Some(nmea)
        } else {
            None
        }
    }

    /// Converts a QMI LOC `MeasurementReport` to `GnssDataPod`.
    pub fn build_gnss_data_pod(&self, rep: &MeasurementReport, boot_ns: i64) -> GnssDataPod {
        let mut clock_flags = (1 << 2) | (1 << 3) | (1 << 4) | (1 << 5) | (1 << 6);
        if rep.has_leap_second {
            clock_flags |= 1 << 0;
        }
        let mut pod = GnssDataPod {
            clock_flags,
            leap_second: rep.leap_second,
            hw_clock_discontinuity_count: rep.hw_clock_discontinuity_count,
            elapsed_realtime_flags: ELAPSED_HAS_TIMESTAMP_NS | ELAPSED_HAS_TIME_UNCERTAINTY_NS,
            time_ns: rep.time_ns,
            full_bias_ns: rep.full_bias_ns,
            bias_ns: rep.bias_ns,
            bias_unc_ns: rep.bias_unc_ns,
            drift_nsps: rep.drift_nsps,
            drift_unc_nsps: rep.drift_unc_nsps,
            elapsed_realtime_ns: boot_ns,
            elapsed_realtime_unc_ns: self.last_time_unc_ns as f64,
            is_full_tracking: u8::from(self.measurement_full_tracking),
            _pad: [0; 3],
            measurement_count: 0,
            measurements: [GnssMeasurementPod::default(); MAX_POD_MEASUREMENTS],
        };

        let n = rep.count.min(MAX_POD_MEASUREMENTS);
        for i in 0..n {
            pod.measurements[i] = decoded_meas_to_pod(&rep.items[i]);
        }
        pod.measurement_count = n as u32;
        pod
    }

    /// Builds a `GnssDebugSnapshotPod` for `IGnssDebug::getDebugData`.
    pub fn debug_snapshot(&self, now_boot_ns: i64, now_realtime_ms: i64) -> GnssDebugSnapshotPod {
        let mut snap = GnssDebugSnapshotPod {
            has_position: 0,
            _pad0: [0; 3],
            sv_count: self.last_sv_list.count,
            time_estimate_ms: if self.last_time_estimate_ms > 0 {
                self.last_time_estimate_ms
            } else {
                now_realtime_ms
            },
            time_uncertainty_ns: self.last_time_unc_ns,
            freq_uncertainty_nsps: 500.0,
            ..Default::default()
        };

        if let Some(loc) = self.last_location {
            let age_ns = now_boot_ns.saturating_sub(self.last_location_boot_ns).max(0);
            snap.has_position = 1;
            snap.latitude_deg = loc.latitude_deg;
            snap.longitude_deg = loc.longitude_deg;
            snap.altitude_m = loc.altitude_m as f32;
            snap.speed_mps = loc.speed_mps as f32;
            snap.bearing_deg = loc.bearing_deg as f32;
            snap.horizontal_accuracy_m = loc.horizontal_accuracy_m;
            snap.vertical_accuracy_m = loc.vertical_accuracy_m;
            snap.speed_accuracy_mps = loc.speed_accuracy_mps;
            snap.bearing_accuracy_deg = loc.bearing_accuracy_deg;
            snap.age_seconds = (age_ns as f64 / 1_000_000_000.0) as f32;
        }
        snap
    }

    /// Converts the Android blocklist into QMI LOC `BlacklistSvMasks` (`0x00B6`)
    /// and constellation blacklist mask (`0x00B8`).
    pub fn compute_qmi_blocklist_masks(&self) -> (crate::qmi_loc::BlacklistSvMasks, u64) {
        let mut sv_masks = crate::qmi_loc::BlacklistSvMasks::default();
        let mut const_mask = 0u64;
        for src in &self.blocklist {
            if src.svid == 0 {
                match src.constellation {
                    ANDROID_CONSTELLATION_GLONASS => const_mask |= 1 << 0,
                    ANDROID_CONSTELLATION_QZSS => const_mask |= 1 << 1,
                    ANDROID_CONSTELLATION_BEIDOU => const_mask |= 1 << 2,
                    ANDROID_CONSTELLATION_GALILEO => const_mask |= 1 << 3,
                    ANDROID_CONSTELLATION_IRNSS => const_mask |= 1 << 5,
                    _ => {}
                }
            } else if src.svid >= 1 && src.svid <= 64 {
                let bit = 1u64 << ((src.svid - 1) as u32);
                match src.constellation {
                    ANDROID_CONSTELLATION_GPS => sv_masks.gps_mask |= bit,
                    ANDROID_CONSTELLATION_GLONASS => sv_masks.glo_mask |= bit,
                    ANDROID_CONSTELLATION_BEIDOU => sv_masks.bds_mask |= bit,
                    ANDROID_CONSTELLATION_GALILEO => sv_masks.gal_mask |= bit,
                    ANDROID_CONSTELLATION_QZSS => sv_masks.qzss_mask |= bit,
                    ANDROID_CONSTELLATION_IRNSS => sv_masks.navic_mask |= bit,
                    _ => {}
                }
            }
        }
        (sv_masks, const_mask)
    }
}

#[inline]
fn decoded_sv_to_pod(sv: &DecodedSv, sv_flags: i32) -> GnssSvInfoPod {
    GnssSvInfoPod {
        svid: sv.android_svid,
        constellation: sv.constellation,
        cn0_dbhz: sv.cn0_dbhz,
        baseband_cn0_dbhz: sv.baseband_cn0_dbhz,
        elevation_deg: sv.elevation_deg,
        azimuth_deg: sv.azimuth_deg,
        carrier_freq_hz: sv.carrier_freq_hz,
        sv_flags,
        _pad: 0,
    }
}

#[inline]
fn decoded_meas_to_pod(m: &DecodedMeasurement) -> GnssMeasurementPod {
    GnssMeasurementPod {
        flags: if m.carrier_freq_hz > 0.0 { 1 << 9 } else { 0 },
        svid: m.svid,
        constellation: m.constellation,
        state: m.state,
        adr_state: m.adr_state,
        multipath: m.multipath,
        received_sv_time_ns: m.received_sv_time_ns,
        received_sv_time_unc_ns: m.received_sv_time_unc_ns,
        carrier_freq_hz: m.carrier_freq_hz,
        cn0_dbhz: m.cn0_dbhz,
        baseband_cn0_dbhz: (m.cn0_dbhz - 3.0).max(0.0),
        pseudorange_rate_mps: m.pseudorange_rate_mps,
        pseudorange_rate_unc_mps: m.pseudorange_rate_unc_mps,
        adr_m: m.adr_m,
        adr_unc_m: m.adr_unc_m,
    }
}
