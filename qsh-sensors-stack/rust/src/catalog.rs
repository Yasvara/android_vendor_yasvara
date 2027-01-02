// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Complete 47-ADSP-datatype -> 69-sensor `onyx` catalog, zero-stall QRTR discovery engine,
//! calibration bias pairing, `ADDITIONAL_INFO` temperature frames, and single-epoll runtime.

use crate::ffi::{
    QshEventPod, QshSensorInfoPod, QSH_EVENT_ADDITIONAL_INFO, QSH_EVENT_DATA_F32,
    QSH_EVENT_META_FLUSH, QSH_EVENT_SCALAR, QSH_EVENT_STEP_COUNTER, QSH_EVENT_UNCAL,
    QSH_EVENT_VEC3, QSH_EVENT_VEC4,
};
use crate::pb::{
    self, BatchSpec, ClientEvent, ClientRequestMsg, ParsedAttributes, ResamplerConfig, SensorUid,
    StdRequest, SuspendConfig, ATTRID_TYPE, MSGID_AR_EVENT, MSGID_CAL_EVENT,
    MSGID_DBTAP_DATA_EVENT, MSGID_DEVICE_ORIENT_EVENT, MSGID_EQM_HAR_EVENT, MSGID_OEM1_DATA,
    MSGID_OEM2_DATA, MSGID_OEM_FOD_EVENT, MSGID_OEM_POCKET_EVENT, MSGID_OIS_MANAGER_EVENT,
    MSGID_PERSIST_MOTION_EVENT, MSGID_PERSIST_STATIONARY_EVENT, MSGID_SIG_MOTION_EVENT,
    MSGID_STD_ATTR_EVENT, MSGID_STD_FLUSH_EVENT, MSGID_STD_ON_CHANGE_CONFIG,
    MSGID_STD_RESAMPLER_CONFIG_EVENT, MSGID_STD_SENSOR_CONFIG, MSGID_STD_SENSOR_EVENT,
    MSGID_STEP_DETECT_EVENT, MSGID_STEP_EVENT, MSGID_STEP_EVENT_CONFIG, MSGID_SUID_EVENT,
    MSGID_TILT_EVENT, RESAMPLER_RATE_FIXED, STATUS_ACCURACY_HIGH, STREAM_TYPE_ON_CHANGE,
    STREAM_TYPE_SINGLE_OUTPUT, STREAM_TYPE_STREAMING,
};
use crate::qmi_sns::{
    self, QrtrCtrlPkt, QrtrEndpoint, QrtrSocket, QRTR_PORT_CTRL, QRTR_RECV_BUF_SIZE,
    QRTR_TYPE_DEL_SERVER, QRTR_TYPE_NEW_SERVER, SNS_CLIENT_SVC_ID,
};
use crate::simd;
use crate::sys::{self, EpollEvent, EventFd, OwnedFd};
use crate::time_sync::{MonotonicGuard, TimeSync};
use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::c_void;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};

// Android SensorFlagBits
pub const SENSOR_FLAG_WAKE_UP: u32 = 1 << 0;
pub const SENSOR_FLAG_CONTINUOUS_MODE: u32 = 0 << 1;
pub const SENSOR_FLAG_ON_CHANGE_MODE: u32 = 1 << 1; // 0x2
pub const SENSOR_FLAG_ONE_SHOT_MODE: u32 = 2 << 1; // 0x4
pub const SENSOR_FLAG_SPECIAL_REPORTING_MODE: u32 = 3 << 1; // 0x6
pub const REPORTING_MODE_MASK: u32 = 0xE;
pub const SENSOR_FLAG_ADDITIONAL_INFO: u32 = 1 << 6; // 0x40
pub const DIRECT_CHANNEL_FLAGS_MASK: u32 = 0x0F80;

// Android AdditionalInfoType
pub const AINFO_BEGIN: u32 = 0;
pub const AINFO_END: u32 = 1;
pub const AINFO_INTERNAL_TEMPERATURE: u32 = 0x10001;
pub const SENSOR_TYPE_META_DATA: i32 = 0;
pub const SENSOR_TYPE_ADDITIONAL_INFO: i32 = 33;
pub const META_DATA_FLUSH_COMPLETE: u32 = 1;

// Android permission strings
const PERM_ACTIVITY_RECOGNITION: &str = "android.permission.ACTIVITY_RECOGNITION";

// Epoll tag encoding
const EPOLL_TAG_WAKE: u64 = 0xFFFF_FFFF_FFFF_0001;
const EPOLL_TAG_CTRL: u64 = 0xFFFF_FFFF_FFFF_0002;
const EPOLL_KIND_MAIN: u64 = 0;
const EPOLL_KIND_CAL: u64 = 1;
const EPOLL_KIND_TEMP: u64 = 2;

#[inline]
const fn encode_epoll_tag(slot_idx: usize, kind: u64) -> u64 {
    ((slot_idx as u64) << 4) | (kind & 0xF)
}

#[inline]
const fn decode_epoll_tag(tag: u64) -> (usize, u64) {
    ((tag >> 4) as usize, tag & 0xF)
}

/// Exact `qsh_sensor::update_handle(int type)` formula verified from `sensors.qsh.so` at `0x54230`.
#[inline]
pub const fn compute_qsh_handle(sensor_type: i32, hw_id: i32, wakeup: bool) -> i32 {
    let base = if sensor_type < 0x10000 {
        (sensor_type * 10) | 1
    } else if sensor_type >= 33_171_000 && sensor_type < 0x0fff_0000 {
        (((sensor_type - 33_171_000) * 10) + 1000) | 1
    } else if sensor_type >= 0x0fff_0000 {
        (((sensor_type - 0x0fff_0000) * 10) + 5000) | 1
    } else {
        0
    };
    base + (hw_id << 1) + (wakeup as i32)
}

/// Wakeup-continuous filter verified from `sensors_hal::init_sensors` (`0x4d094..0x4d0dc`).
#[inline]
pub const fn is_excluded_wakeup_continuous(flags: u32) -> bool {
    (flags & SENSOR_FLAG_WAKE_UP) != 0
        && (flags & REPORTING_MODE_MASK) == SENSOR_FLAG_CONTINUOUS_MODE
}

/// Every supported ADSP datatype on `onyx` (all 47 `sensors_list.txt` entries + optional `accel_cal`).
pub const KNOWN_ADSP_DATATYPES: &[&str] = &[
    // Exposed 43 datatypes
    "accel",
    "mag",
    "ori",
    "gyro",
    "ambient_light",
    "gravity",
    "akm_rotv",
    "game_rv",
    "sig_motion",
    "oem_step_detector",
    "oem_step_counter",
    "geomag_rv",
    "tilt",
    "device_orient",
    "persist_stationary_detect",
    "persist_motion_detect",
    "ambient_light_cal_strm",
    "sar_sensor",
    "NonUi",
    "sar_algo",
    "Aod",
    "fod_detector",
    "elevator",
    "pickup",
    "screen_down",
    "knuckle",
    "oem_treadmill",
    "dbtap",
    "ambient_light_back",
    "flicker",
    "har",
    "ambient_light_back_strm",
    "activity_recognition",
    "ois_manager",
    "traffic_detect",
    "eqm",
    "ambient_light_raw",
    "oem_collision_detection",
    "gpd",
    "oem_offbody_detect",
    "basement_detect",
    "holder",
    "healthy_use_of_mobile",
    // Internal / helper / fallback datatypes (4 on onyx + optional accel_cal)
    "gyro_cal",
    "mag_cal",
    "accel_cal",
    "sensor_temperature",
    "pedometer",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecodeProfile {
    AccelCal,
    AccelUncal,
    MagCal,
    MagUncal,
    Ori,
    GyroCal,
    GyroUncal,
    AmbientLightStrict, // status == 3 && len >= 2
    AmbientLightRaw,    // NO status filter (yasvara-alsd!)
    Gravity,            // data[0..3]
    LinearAcceleration, // data[3..6] from shared "gravity" SUID
    RotvAppendNeg1,     // akm_rotv & geomag_rv: data[0..4] + data[4] = -1.0
    GameRv,             // data[0..4]
    SigMotion,          // 0x304 -> 1.0 + auto-deactivate
    StepDetector,       // 0x401 / 0x404 / 0x405 -> 1.0
    StepCounter,        // 0x401 / 0x404 / 0x307 -> monotonic u64
    Tilt,               // 0x306 -> 1.0
    DeviceOrient,       // 0x401 or 0x308
    StationaryDetect,   // 0x302 -> 1.0 + auto-deactivate
    MotionDetect,       // 0x301 -> 1.0 + auto-deactivate
    StdDataF32,         // 0x401 -> copy up to 16 floats
    Oem1Data,           // 0x400 -> sns_oem1_data (up to 3 floats)
    Oem1Holder,         // 0x400 + best-effort audio_holder_socket_0 notify
    Oem1PickupWakeup,   // 0x400 -> one-shot wakeup (flags=0x5) + auto-deactivate
    Oem2NonUi,          // 0x400 -> sns_oem2_data (batch_period forced to 0)
    Oem2Pocket,         // 0x376 (fallback 0x400) -> 0.0 -> 5.0 remap!
    Dbtap,              // 0x400 or 0x373
    HarEqm,             // 0x422 -> EqmHarEvent
    ActivityRec,        // 0x320 -> 4 int32 states cast to f32
    OisManager,         // 0x400 -> up to 14 floats
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WakeVariantPolicy {
    NonWakeupOnly,
    WakeupOnly,
    Both,
}

#[derive(Clone, Copy, Debug)]
struct SensorTemplate {
    adsp_type: &'static str,
    android_type: i32,
    string_type: &'static str,
    report_mode_flag: u32,
    wake_policy: WakeVariantPolicy,
    profile: DecodeProfile,
    fifo_max: u32,
    fifo_rsv: u32,
    override_name_nw: Option<&'static str>,
    override_name_w: Option<&'static str>,
    override_max_range: Option<f32>,
    override_resolution: Option<f32>,
    permission: &'static str,
    cal_datatype: Option<&'static str>,
    pair_sensor_temp: bool,
    force_resampling_if_phys: bool,
    force_batch_period_zero: bool,
    clamp_max_period_ns: Option<i64>,
    pickup_oneshot_wakeup: bool,
}

const fn base_template(
    adsp_type: &'static str,
    android_type: i32,
    string_type: &'static str,
    report_mode_flag: u32,
    wake_policy: WakeVariantPolicy,
    profile: DecodeProfile,
) -> SensorTemplate {
    SensorTemplate {
        adsp_type,
        android_type,
        string_type,
        report_mode_flag,
        wake_policy,
        profile,
        fifo_max: 10_000,
        fifo_rsv: 0,
        override_name_nw: None,
        override_name_w: None,
        override_max_range: None,
        override_resolution: None,
        permission: "",
        cal_datatype: None,
        pair_sensor_temp: false,
        force_resampling_if_phys: false,
        force_batch_period_zero: false,
        clamp_max_period_ns: None,
        pickup_oneshot_wakeup: false,
    }
}

/// Complete declarative table mapping all 43 exposed `onyx` ADSP datatypes -> 69 SubHAL sensors.
fn sensor_templates(has_oem_step_det: bool, has_oem_step_cnt: bool) -> Vec<SensorTemplate> {
    let mut v = Vec::with_capacity(50);

    // 1. accel (#1) + accel_uncal (#26)
    v.push(SensorTemplate {
        fifo_rsv: 3000,
        cal_datatype: Some("accel_cal"),
        force_resampling_if_phys: true,
        ..base_template(
            "accel",
            1,
            "android.sensor.accelerometer",
            SENSOR_FLAG_CONTINUOUS_MODE,
            WakeVariantPolicy::NonWakeupOnly,
            DecodeProfile::AccelCal,
        )
    });
    v.push(SensorTemplate {
        fifo_rsv: 3000,
        cal_datatype: Some("accel_cal"),
        force_resampling_if_phys: true,
        ..base_template(
            "accel",
            35,
            "android.sensor.accelerometer_uncalibrated",
            SENSOR_FLAG_CONTINUOUS_MODE,
            WakeVariantPolicy::NonWakeupOnly,
            DecodeProfile::AccelUncal,
        )
    });

    // 2. mag (#2) + mag_uncal (#10)
    v.push(SensorTemplate {
        fifo_rsv: 600,
        cal_datatype: Some("mag_cal"),
        force_resampling_if_phys: true,
        ..base_template(
            "mag",
            2,
            "android.sensor.magnetic_field",
            SENSOR_FLAG_CONTINUOUS_MODE,
            WakeVariantPolicy::NonWakeupOnly,
            DecodeProfile::MagCal,
        )
    });
    v.push(SensorTemplate {
        fifo_rsv: 600,
        cal_datatype: Some("mag_cal"),
        force_resampling_if_phys: true,
        ..base_template(
            "mag",
            14,
            "android.sensor.magnetic_field_uncalibrated",
            SENSOR_FLAG_CONTINUOUS_MODE,
            WakeVariantPolicy::NonWakeupOnly,
            DecodeProfile::MagUncal,
        )
    });

    // 3. ori (#3)
    v.push(SensorTemplate {
        fifo_rsv: 300,
        ..base_template(
            "ori",
            3,
            "android.sensor.orientation",
            SENSOR_FLAG_CONTINUOUS_MODE,
            WakeVariantPolicy::NonWakeupOnly,
            DecodeProfile::Ori,
        )
    });

    // 4. gyro (#4) + gyro_uncal (#12) — paired with gyro_cal + sensor_temperature (ADDITIONAL_INFO 0x40)
    v.push(SensorTemplate {
        cal_datatype: Some("gyro_cal"),
        pair_sensor_temp: true,
        force_resampling_if_phys: true,
        ..base_template(
            "gyro",
            4,
            "android.sensor.gyroscope",
            SENSOR_FLAG_CONTINUOUS_MODE,
            WakeVariantPolicy::NonWakeupOnly,
            DecodeProfile::GyroCal,
        )
    });
    v.push(SensorTemplate {
        cal_datatype: Some("gyro_cal"),
        pair_sensor_temp: true,
        force_resampling_if_phys: true,
        ..base_template(
            "gyro",
            16,
            "android.sensor.gyroscope_uncalibrated",
            SENSOR_FLAG_CONTINUOUS_MODE,
            WakeVariantPolicy::NonWakeupOnly,
            DecodeProfile::GyroUncal,
        )
    });

    // 5-6. ambient_light (#5 NW, #6 W) — STRICT status == 3 && len >= 2 filter
    v.push(base_template(
        "ambient_light",
        5,
        "android.sensor.light",
        SENSOR_FLAG_ON_CHANGE_MODE,
        WakeVariantPolicy::Both,
        DecodeProfile::AmbientLightStrict,
    ));

    // 7-8. gravity (#7) + linear_acceleration (#8) sharing `"gravity"` SUID
    v.push(SensorTemplate {
        fifo_rsv: 300,
        ..base_template(
            "gravity",
            9,
            "android.sensor.gravity",
            SENSOR_FLAG_CONTINUOUS_MODE,
            WakeVariantPolicy::NonWakeupOnly,
            DecodeProfile::Gravity,
        )
    });
    v.push(SensorTemplate {
        fifo_rsv: 300,
        override_name_nw: Some("linear_acceleration"),
        ..base_template(
            "gravity",
            10,
            "android.sensor.linear_acceleration",
            SENSOR_FLAG_CONTINUOUS_MODE,
            WakeVariantPolicy::NonWakeupOnly,
            DecodeProfile::LinearAcceleration,
        )
    });

    // 9. akm_rotv (#9) — data[4] = -1.0, sample_period_ns <= 200ms
    v.push(SensorTemplate {
        override_max_range: Some(1.0),
        override_resolution: Some(0.01),
        clamp_max_period_ns: Some(200_000_000),
        ..base_template(
            "akm_rotv",
            11,
            "android.sensor.rotation_vector",
            SENSOR_FLAG_CONTINUOUS_MODE,
            WakeVariantPolicy::NonWakeupOnly,
            DecodeProfile::RotvAppendNeg1,
        )
    });

    // 11. game_rv (#11)
    v.push(SensorTemplate {
        fifo_rsv: 300,
        override_max_range: Some(1.0),
        override_resolution: Some(0.01),
        ..base_template(
            "game_rv",
            15,
            "android.sensor.game_rotation_vector",
            SENSOR_FLAG_CONTINUOUS_MODE,
            WakeVariantPolicy::NonWakeupOnly,
            DecodeProfile::GameRv,
        )
    });

    // 13. sig_motion (#13 W-only one-shot)
    v.push(SensorTemplate {
        fifo_max: 0,
        override_max_range: Some(1.0),
        override_resolution: Some(1.0),
        ..base_template(
            "sig_motion",
            17,
            "android.sensor.significant_motion",
            SENSOR_FLAG_ONE_SHOT_MODE,
            WakeVariantPolicy::WakeupOnly,
            DecodeProfile::SigMotion,
        )
    });

    // 14-15. oem_step_detector (or pedometer fallback)
    let step_det_dt = if has_oem_step_det {
        "oem_step_detector"
    } else {
        "pedometer"
    };
    v.push(SensorTemplate {
        fifo_rsv: 300,
        override_max_range: Some(1.0),
        override_resolution: Some(1.0),
        permission: PERM_ACTIVITY_RECOGNITION,
        ..base_template(
            step_det_dt,
            18,
            "android.sensor.step_detector",
            SENSOR_FLAG_SPECIAL_REPORTING_MODE,
            WakeVariantPolicy::Both,
            DecodeProfile::StepDetector,
        )
    });

    // 16-17. oem_step_counter (or pedometer fallback)
    let step_cnt_dt = if has_oem_step_cnt {
        "oem_step_counter"
    } else {
        "pedometer"
    };
    v.push(SensorTemplate {
        fifo_rsv: 300,
        override_max_range: Some(4_294_967_295.0),
        override_resolution: Some(1.0),
        permission: PERM_ACTIVITY_RECOGNITION,
        ..base_template(
            step_cnt_dt,
            19,
            "android.sensor.step_counter",
            SENSOR_FLAG_ON_CHANGE_MODE,
            WakeVariantPolicy::Both,
            DecodeProfile::StepCounter,
        )
    });

    // 18. geomag_rv (#18) — data[4] = -1.0
    v.push(SensorTemplate {
        override_max_range: Some(1.0),
        override_resolution: Some(0.01),
        ..base_template(
            "geomag_rv",
            20,
            "android.sensor.geomagnetic_rotation_vector",
            SENSOR_FLAG_CONTINUOUS_MODE,
            WakeVariantPolicy::NonWakeupOnly,
            DecodeProfile::RotvAppendNeg1,
        )
    });

    // 19. tilt (#19 W-only special)
    v.push(SensorTemplate {
        override_max_range: Some(1.0),
        override_resolution: Some(1.0),
        ..base_template(
            "tilt",
            22,
            "android.sensor.tilt_detector",
            SENSOR_FLAG_SPECIAL_REPORTING_MODE,
            WakeVariantPolicy::WakeupOnly,
            DecodeProfile::Tilt,
        )
    });

    // 20-21. device_orient (#20 NW, #21 W)
    v.push(SensorTemplate {
        override_max_range: Some(1.0),
        override_resolution: Some(1.0),
        ..base_template(
            "device_orient",
            27,
            "android.sensor.device_orientation",
            SENSOR_FLAG_ON_CHANGE_MODE,
            WakeVariantPolicy::Both,
            DecodeProfile::DeviceOrient,
        )
    });

    // 22-23. persist_stationary_detect (#22 NW, #23 W)
    v.push(SensorTemplate {
        fifo_max: 0,
        override_name_nw: Some("stationary_detect"),
        override_name_w: Some("stationary_detect_wakeup"),
        override_max_range: Some(1.0),
        override_resolution: Some(1.0),
        ..base_template(
            "persist_stationary_detect",
            29,
            "android.sensor.stationary_detect",
            SENSOR_FLAG_ONE_SHOT_MODE,
            WakeVariantPolicy::Both,
            DecodeProfile::StationaryDetect,
        )
    });

    // 24-25. persist_motion_detect (#24 NW, #25 W)
    v.push(SensorTemplate {
        fifo_max: 0,
        override_name_nw: Some("motion_detect"),
        override_name_w: Some("motion_detect_wakeup"),
        override_max_range: Some(1.0),
        override_resolution: Some(1.0),
        ..base_template(
            "persist_motion_detect",
            30,
            "android.sensor.motion_detect",
            SENSOR_FLAG_ONE_SHOT_MODE,
            WakeVariantPolicy::Both,
            DecodeProfile::MotionDetect,
        )
    });

    // 27. ambient_light_cal_strm (#27)
    v.push(base_template(
        "ambient_light_cal_strm",
        33_171_007,
        "xiaomi.sensor.ambientlight.factory",
        SENSOR_FLAG_CONTINUOUS_MODE,
        WakeVariantPolicy::NonWakeupOnly,
        DecodeProfile::StdDataF32,
    ));

    // 28. sar_sensor (#28)
    v.push(base_template(
        "sar_sensor",
        33_171_015,
        "xiaomi.sensor.sar",
        SENSOR_FLAG_CONTINUOUS_MODE,
        WakeVariantPolicy::NonWakeupOnly,
        DecodeProfile::StdDataF32,
    ));

    // 29-30. NonUi (#29 NW, #30 W) — batch_period forced to 0
    v.push(SensorTemplate {
        force_batch_period_zero: true,
        ..base_template(
            "NonUi",
            33_171_027,
            "xiaomi.sensor.nonui",
            SENSOR_FLAG_ON_CHANGE_MODE,
            WakeVariantPolicy::Both,
            DecodeProfile::Oem2NonUi,
        )
    });

    // 31. sar_algo (#31 W-only)
    v.push(base_template(
        "sar_algo",
        33_171_028,
        "xiaomi.sensor.sar_algo",
        SENSOR_FLAG_ON_CHANGE_MODE,
        WakeVariantPolicy::WakeupOnly,
        DecodeProfile::StdDataF32,
    ));

    // 32. Aod (#32 W-only)
    v.push(base_template(
        "Aod",
        33_171_029,
        "xiaomi.sensor.aod",
        SENSOR_FLAG_SPECIAL_REPORTING_MODE,
        WakeVariantPolicy::WakeupOnly,
        DecodeProfile::Oem1Data,
    ));

    // 33. fod_detector (#33 W-only)
    v.push(base_template(
        "fod_detector",
        33_171_030,
        "xiaomi.sensor.fod_detector",
        SENSOR_FLAG_SPECIAL_REPORTING_MODE,
        WakeVariantPolicy::WakeupOnly,
        DecodeProfile::StdDataF32,
    ));

    // 34. elevator (#34 W-only)
    v.push(base_template(
        "elevator",
        33_171_034,
        "xiaomi.sensor.elevator",
        SENSOR_FLAG_SPECIAL_REPORTING_MODE,
        WakeVariantPolicy::WakeupOnly,
        DecodeProfile::StdDataF32,
    ));

    // 35a & 35. pickup (#35a NW flags=0x6 dropped by HalProxy; #35 W flags=0x5 one-shot|wakeup!)
    v.push(SensorTemplate {
        override_name_nw: Some("pickup Non-wakeup"),
        override_name_w: Some("pickup Wakeup"),
        pickup_oneshot_wakeup: true,
        ..base_template(
            "pickup",
            33_171_036,
            "xiaomi.sensor.pickup",
            SENSOR_FLAG_SPECIAL_REPORTING_MODE,
            WakeVariantPolicy::Both,
            DecodeProfile::Oem1Data,
        )
    });

    // 36-37. screen_down (#36 NW, #37 W)
    v.push(base_template(
        "screen_down",
        33_171_037,
        "xiaomi.sensor.screen_down",
        SENSOR_FLAG_ON_CHANGE_MODE,
        WakeVariantPolicy::Both,
        DecodeProfile::StdDataF32,
    ));

    // 38-39. knuckle (#38 NW, #39 W)
    v.push(base_template(
        "knuckle",
        33_171_038,
        "xiaomi.sensor.knuckle",
        SENSOR_FLAG_SPECIAL_REPORTING_MODE,
        WakeVariantPolicy::Both,
        DecodeProfile::Oem1Data,
    ));

    // 40-41. oem_treadmill (#40 NW, #41 W)
    v.push(SensorTemplate {
        fifo_rsv: 300,
        override_max_range: Some(1.0),
        override_resolution: Some(1.0),
        ..base_template(
            "oem_treadmill",
            33_171_041,
            "xiaomi.sensor.treadmill",
            SENSOR_FLAG_SPECIAL_REPORTING_MODE,
            WakeVariantPolicy::Both,
            DecodeProfile::Oem1Data,
        )
    });

    // 42-43. dbtap (#42 NW, #43 W)
    v.push(base_template(
        "dbtap",
        33_171_045,
        "xiaomi.sensor.dbtap",
        SENSOR_FLAG_SPECIAL_REPORTING_MODE,
        WakeVariantPolicy::Both,
        DecodeProfile::Dbtap,
    ));

    // 44-45. ambient_light_back (#44 NW, #45 W — used by yasvara-alsd!) STRICT status==3 && len>=2
    v.push(base_template(
        "ambient_light_back",
        33_171_055,
        "xiaomi.sensor.back_lux",
        SENSOR_FLAG_ON_CHANGE_MODE,
        WakeVariantPolicy::Both,
        DecodeProfile::AmbientLightStrict,
    ));

    // 46-47. flicker (#46 NW, #47 W)
    v.push(base_template(
        "flicker",
        33_171_056,
        "xiaomi.sensor.flicker",
        SENSOR_FLAG_ON_CHANGE_MODE,
        WakeVariantPolicy::Both,
        DecodeProfile::StdDataF32,
    ));

    // 48-49. har (#48 NW, #49 W) — msg_id = 0x422
    v.push(SensorTemplate {
        fifo_max: 0,
        override_name_nw: Some("har"),
        override_name_w: Some("har_wakeup"),
        override_max_range: Some(1.0),
        override_resolution: Some(1.0),
        ..base_template(
            "har",
            33_171_070,
            "xiaomi.sensor.har",
            SENSOR_FLAG_ON_CHANGE_MODE,
            WakeVariantPolicy::Both,
            DecodeProfile::HarEqm,
        )
    });

    // 50. ambient_light_back_strm (#50)
    v.push(base_template(
        "ambient_light_back_strm",
        33_171_085,
        "xiaomi.sensor.back_lux_strm",
        SENSOR_FLAG_CONTINUOUS_MODE,
        WakeVariantPolicy::NonWakeupOnly,
        DecodeProfile::StdDataF32,
    ));

    // 51-52. activity_recognition (#51 NW, #52 W)
    v.push(SensorTemplate {
        fifo_rsv: 300,
        ..base_template(
            "activity_recognition",
            33_171_090,
            "xiaomi.sensor.activity_recognition",
            SENSOR_FLAG_SPECIAL_REPORTING_MODE,
            WakeVariantPolicy::Both,
            DecodeProfile::ActivityRec,
        )
    });

    // 53. oem_pocket (#53 NW) — shares `"NonUi"` SUID, `0x376`, 0.0 -> 5.0 remap!
    v.push(SensorTemplate {
        override_name_nw: Some("pocket_mode  Non-wakeup"),
        ..base_template(
            "NonUi",
            33_171_095,
            "xiaomi.sensor.oem_pocket",
            SENSOR_FLAG_ON_CHANGE_MODE,
            WakeVariantPolicy::NonWakeupOnly,
            DecodeProfile::Oem2Pocket,
        )
    });

    // 54. ois_manager (#54)
    v.push(base_template(
        "ois_manager",
        33_171_096,
        "xiaomi.sensor.ois_sensor",
        SENSOR_FLAG_CONTINUOUS_MODE,
        WakeVariantPolicy::NonWakeupOnly,
        DecodeProfile::OisManager,
    ));

    // 55-56. traffic_detect (#55 NW, #56 W)
    v.push(base_template(
        "traffic_detect",
        33_171_097,
        "xiaomi.sensor.traffic_detect",
        SENSOR_FLAG_SPECIAL_REPORTING_MODE,
        WakeVariantPolicy::Both,
        DecodeProfile::StdDataF32,
    ));

    // 57-58. eqm (#57 NW, #58 W) — msg_id = 0x422
    v.push(SensorTemplate {
        fifo_max: 0,
        override_name_nw: Some("eqm"),
        override_name_w: Some("eqm_wakeup"),
        override_max_range: Some(1.0),
        override_resolution: Some(1.0),
        ..base_template(
            "eqm",
            33_171_100,
            "xiaomi.sensor.eqm",
            SENSOR_FLAG_ON_CHANGE_MODE,
            WakeVariantPolicy::Both,
            DecodeProfile::HarEqm,
        )
    });

    // 59. ambient_light_raw (#59 NW — used by yasvara-alsd!) NO status filter!
    v.push(base_template(
        "ambient_light_raw",
        33_171_111,
        "xiaomi.sensor.ambientlight.raw",
        SENSOR_FLAG_SPECIAL_REPORTING_MODE,
        WakeVariantPolicy::NonWakeupOnly,
        DecodeProfile::AmbientLightRaw,
    ));

    // 60-61. oem_collision_detection (#60 NW, #61 W)
    v.push(base_template(
        "oem_collision_detection",
        33_171_115,
        "xiaomi.sensor.oem_collision_detection",
        SENSOR_FLAG_SPECIAL_REPORTING_MODE,
        WakeVariantPolicy::Both,
        DecodeProfile::Oem1Data,
    ));

    // 62. gpd (#62 NW-only)
    v.push(base_template(
        "gpd",
        33_171_120,
        "xiaomi.sensor.gpd",
        SENSOR_FLAG_ON_CHANGE_MODE,
        WakeVariantPolicy::NonWakeupOnly,
        DecodeProfile::Oem1Data,
    ));

    // 63. oem_offbody_detect (#63 W-only)
    v.push(base_template(
        "oem_offbody_detect",
        33_171_121,
        "xiaomi.sensor.oem_offbody_detect",
        SENSOR_FLAG_SPECIAL_REPORTING_MODE,
        WakeVariantPolicy::WakeupOnly,
        DecodeProfile::StdDataF32,
    ));

    // 64-65. basement_detect (#64 NW, #65 W)
    v.push(base_template(
        "basement_detect",
        33_171_122,
        "xiaomi.sensor.basement_detect",
        SENSOR_FLAG_SPECIAL_REPORTING_MODE,
        WakeVariantPolicy::Both,
        DecodeProfile::StdDataF32,
    ));

    // 66-67. holder (#66 NW, #67 W)
    v.push(base_template(
        "holder",
        33_171_125,
        "xiaomi.sensor.oem_holder",
        SENSOR_FLAG_SPECIAL_REPORTING_MODE,
        WakeVariantPolicy::Both,
        DecodeProfile::Oem1Holder,
    ));

    // 68. healthy_use_of_mobile (#68)
    v.push(SensorTemplate {
        override_max_range: Some(1.0),
        override_resolution: Some(1.0),
        ..base_template(
            "healthy_use_of_mobile",
            33_171_128,
            "xiaomi.sensor.healthy_use_of_mobile",
            SENSOR_FLAG_CONTINUOUS_MODE,
            WakeVariantPolicy::NonWakeupOnly,
            DecodeProfile::StdDataF32,
        )
    });

    v
}

/// Discovered ADSP sensor entry before Android catalog expansion.
#[derive(Clone, Debug)]
pub struct DiscoveredAdspSensor {
    pub data_type: String,
    pub suid: SensorUid,
    pub attrs: ParsedAttributes,
}

/// Timestamp-ordered calibration sample (`gyro_cal` / `mag_cal` / `accel_cal`).
#[derive(Clone, Copy, Debug)]
pub struct CalSample {
    pub qtimer_ts: u64,
    pub bias: [f32; 3],
    pub status: u8,
}

/// Timestamp-matched calibration queue + NEON bias subtraction state.
#[derive(Clone, Debug, Default)]
pub struct CalibrationState {
    queue: VecDeque<CalSample>,
    pub current_bias: [f32; 3],
    pub current_status: u8,
}

impl CalibrationState {
    pub fn push(&mut self, sample: CalSample) {
        if self.queue.len() >= 64 {
            self.queue.pop_front();
        }
        self.queue.push_back(sample);
    }

    /// Advances calibration state to the latest sample with `qtimer_ts <= sample_ts`.
    pub fn advance_to(&mut self, sample_qtimer_ts: u64) {
        while let Some(&front) = self.queue.front() {
            if front.qtimer_ts <= sample_qtimer_ts {
                self.current_bias = front.bias;
                self.current_status = front.status;
                self.queue.pop_front();
            } else {
                break;
            }
        }
    }

    #[inline]
    pub fn apply_calibrated(&mut self, raw: [f32; 3], raw_status: u8, qtimer_ts: u64) -> ([f32; 3], u8) {
        self.advance_to(qtimer_ts);
        let corrected = simd::sub_bias_3axis(raw, self.current_bias);
        let status = if self.current_status == 0 && self.current_bias == [0.0; 3] {
            raw_status
        } else {
            self.current_status.min(raw_status)
        };
        (corrected, status)
    }

    #[inline]
    pub fn apply_uncalibrated(&mut self, raw: [f32; 3], qtimer_ts: u64) -> [f32; 6] {
        self.advance_to(qtimer_ts);
        [
            raw[0],
            raw[1],
            raw[2],
            self.current_bias[0],
            self.current_bias[1],
            self.current_bias[2],
        ]
    }
}

/// Persistent monotonic step counter state across deactivate/reactivate & SSR.
#[derive(Clone, Copy, Debug, Default)]
pub struct StepCounterState {
    pub persist_count: u64,
    pub base_adsp_count: u64,
    pub last_adsp_count: u64,
    pub needs_rebase: bool,
}

impl StepCounterState {
    pub fn on_activate(&mut self) {
        self.needs_rebase = true;
    }

    pub fn update(&mut self, adsp_count: u64) -> u64 {
        if self.needs_rebase {
            self.base_adsp_count = adsp_count;
            self.last_adsp_count = adsp_count;
            self.needs_rebase = false;
            return self.persist_count;
        }
        if adsp_count < self.last_adsp_count {
            // ADSP restarted or counter wrapped: preserve monotonic total and rebase.
            self.base_adsp_count = 0;
            self.persist_count = self.persist_count.saturating_add(adsp_count);
            self.last_adsp_count = adsp_count;
            return self.persist_count;
        }
        let delta = adsp_count - self.last_adsp_count;
        self.persist_count = self.persist_count.saturating_add(delta);
        self.last_adsp_count = adsp_count;
        self.persist_count
    }
}

/// Optional 8-sample magnetometer moving average filter.
#[derive(Clone, Copy, Debug, Default)]
pub struct MagFilterState {
    ring: [[f32; 3]; 8],
    count: usize,
    idx: usize,
}

impl MagFilterState {
    pub fn reset(&mut self) {
        self.ring = [[0.0; 3]; 8];
        self.count = 0;
        self.idx = 0;
    }

    pub fn push(&mut self, sample: [f32; 3]) -> [f32; 3] {
        self.ring[self.idx] = sample;
        self.idx = (self.idx + 1) & 7;
        if self.count < 8 {
            self.count += 1;
            return sample;
        }
        simd::mag_moving_avg_8(&self.ring)
    }
}

/// Complete sensor descriptor + runtime state for one exposed SubHAL sensor.
pub struct SensorEntry {
    pub info: QshSensorInfoPod,
    pub suid: SensorUid,
    pub adsp_type: String,
    pub profile: DecodeProfile,
    pub stream_type: i64,
    pub is_wakeup: bool,
    pub resampling: bool,
    pub force_batch_period_zero: bool,
    pub clamp_max_period_ns: Option<i64>,
    pub cal_suid: Option<SensorUid>,
    pub temp_suid: Option<SensorUid>,

    // Mutable runtime state
    pub active: bool,
    pub sample_period_ns: i64,
    pub max_report_latency_ns: i64,
    pub pending_flushes: u32,
    pub mono: MonotonicGuard,
    pub has_last_payload: bool,
    pub last_payload: [f32; 16],
    pub last_step_count: u64,
    pub cal: CalibrationState,
    pub step_state: StepCounterState,
    pub mag_filter: MagFilterState,
    pub mag_filter_enabled: bool,

    // Dedicated QRTR sockets (lazy-opened on activate, closed on deactivate)
    main_sock: Option<QrtrSocket>,
    cal_sock: Option<QrtrSocket>,
    temp_sock: Option<QrtrSocket>,
}

impl SensorEntry {
    #[inline]
    pub fn reporting_mode(&self) -> u32 {
        self.info.flags & REPORTING_MODE_MASK
    }

    #[inline]
    pub fn is_one_shot(&self) -> bool {
        self.reporting_mode() == SENSOR_FLAG_ONE_SHOT_MODE
    }

    #[inline]
    pub fn is_on_change(&self) -> bool {
        self.reporting_mode() == SENSOR_FLAG_ON_CHANGE_MODE
    }

    /// Exact `sensor::set_config(sample_period_ns, max_report_latency_ns)` clamping rules (`qsh_spec.md` §4.4).
    pub fn compute_clamped_period_ns(&self, mut sample_period_ns: i64) -> i64 {
        if let Some(cap) = self.clamp_max_period_ns {
            if sample_period_ns > cap || sample_period_ns <= 0 {
                sample_period_ns = cap;
            }
        }
        if self.is_on_change() {
            // ON_CHANGE sensors do NOT clamp `sample_period_ns`.
            return sample_period_ns.max(0);
        }
        let min_delay_ns = if self.info.min_delay > 0 {
            (self.info.min_delay as i64 * 1000).max(1_000_000)
        } else {
            0
        };
        let max_delay_ns = if self.info.max_delay > 0 {
            self.info.max_delay as i64 * 1000
        } else {
            0
        };
        if max_delay_ns == 0 {
            return 0;
        }
        sample_period_ns.clamp(min_delay_ns, max_delay_ns)
    }

    /// Builds the exact `sns_client_request_msg` config packet for this sensor.
    pub fn encode_config_request(&self, out: &mut [u8]) -> Result<usize, pb::PbError> {
        let nowk_ids: &[u32] = if self.resampling {
            &[MSGID_STD_RESAMPLER_CONFIG_EVENT]
        } else {
            &[]
        };
        let susp_config = SuspendConfig {
            client_proc_type: pb::PROC_APSS,
            delivery_type: if self.is_wakeup {
                pb::DELIVERY_WAKEUP
            } else {
                pb::DELIVERY_NO_WAKEUP
            },
            nowakeup_msg_ids: nowk_ids,
        };

        let mut payload_buf = [0u8; 16];
        let (msg_id, payload_len, batch_us, flush_us, resampler) =
            if self.stream_type == STREAM_TYPE_STREAMING
                && self.reporting_mode() == SENSOR_FLAG_CONTINUOUS_MODE
            {
                let sp_ns = if self.sample_period_ns > 0 {
                    self.sample_period_ns
                } else if self.info.min_delay > 0 {
                    self.info.min_delay as i64 * 1000
                } else {
                    20_000_000 // 50 Hz safe fallback
                };
                let rate_hz = (1_000_000_000.0f64 / sp_ns as f64) as f32;
                let plen = pb::encode_std_sensor_config(rate_hz, &mut payload_buf)?;
                let b_us = (self.max_report_latency_ns.max(0) / 1000).min(u32::MAX as i64) as u32;
                let f_us = if b_us > 0 {
                    Some(b_us.saturating_add((b_us / 2).max(100_000)))
                } else {
                    Some(0)
                };
                let resamp = if self.resampling {
                    Some(ResamplerConfig {
                        rate_type: RESAMPLER_RATE_FIXED,
                        filter: true,
                    })
                } else {
                    None
                };
                (MSGID_STD_SENSOR_CONFIG, plen, b_us, f_us, resamp)
            } else {
                // ON_CHANGE / SINGLE_OUTPUT / SPECIAL
                let mut b_us =
                    (self.max_report_latency_ns.max(0) / 1000).min(u32::MAX as i64) as u32;
                if b_us == 0 && self.is_on_change() && self.sample_period_ns > 0 {
                    b_us = (self.sample_period_ns / 1000).min(u32::MAX as i64) as u32;
                }
                if self.force_batch_period_zero {
                    b_us = 0;
                }
                let f_us = if b_us > 0 {
                    Some(b_us.saturating_add((b_us / 2).max(100_000)))
                } else {
                    None
                };
                (MSGID_STD_ON_CHANGE_CONFIG, 0, b_us, f_us, None)
            };

        let batching = if batch_us > 0 || flush_us.is_some() {
            Some(BatchSpec {
                batch_period: batch_us,
                flush_period: flush_us,
                flush_only: false,
                max_batch: false,
            })
        } else {
            None
        };

        let req = ClientRequestMsg {
            suid: self.suid,
            msg_id,
            susp_config,
            request: StdRequest {
                batching,
                payload: &payload_buf[..payload_len],
                is_passive: false,
            },
            resampler_config: resampler,
            threshold_config: None,
        };
        pb::encode_client_request(&req, out)
    }

    /// Decodes a single ADSP `ClientEvent` into 0..N `QshEventPod`s, enforcing:
    /// - strict monotonicity,
    /// - NEON 64-byte ON_CHANGE payload deduplication,
    /// - calibration bias subtraction (`vsubq_f32`),
    /// - `ambient_light` / `ambient_light_back` strict filter (`status == 3 && len >= 2`),
    /// - `ambient_light_raw` unfiltered pass-through,
    /// - `NonUi` / `oem_pocket` (`0.0 -> 5.0` remap),
    /// - `akm_rotv` / `geomag_rv` `data[4] = -1.0`,
    /// - `step_counter` monotonic `u64`,
    /// - `flush` meta-data events,
    /// - one-shot auto-deactivation signal (returned as `bool`).
    pub fn decode_event(
        &mut self,
        ev: ClientEvent<'_>,
        boottime_ns: i64,
        out: &mut Vec<QshEventPod>,
    ) -> bool {
        if ev.msg_id == MSGID_STD_FLUSH_EVENT {
            if self.pending_flushes > 0 {
                self.pending_flushes -= 1;
            }
            out.push(QshEventPod {
                timestamp: 0,
                sensor_handle: self.info.handle,
                sensor_type: SENSOR_TYPE_META_DATA,
                data: [0.0; 16],
                step_count: 0,
                aux_u32: META_DATA_FLUSH_COMPLETE,
                kind: QSH_EVENT_META_FLUSH,
                status: 0,
                is_wakeup: self.is_wakeup as u8,
                data_len: 0,
            });
            return false;
        }

        let mut pod = QshEventPod {
            timestamp: boottime_ns,
            sensor_handle: self.info.handle,
            sensor_type: self.info.sensor_type,
            data: [0.0; 16],
            step_count: 0,
            aux_u32: 0,
            kind: QSH_EVENT_DATA_F32,
            status: 0,
            is_wakeup: self.is_wakeup as u8,
            data_len: 0,
        };
        let mut auto_deactivate = false;

        match self.profile {
            DecodeProfile::AccelCal | DecodeProfile::GyroCal | DecodeProfile::MagCal => {
                if ev.msg_id != MSGID_STD_SENSOR_EVENT {
                    return false;
                }
                let Ok(se) = pb::decode_std_sensor_event(ev.payload) else {
                    return false;
                };
                if se.data_len < 3 {
                    return false;
                }
                let mut raw = [se.data[0], se.data[1], se.data[2]];
                if self.profile == DecodeProfile::MagCal && self.mag_filter_enabled {
                    raw = self.mag_filter.push(raw);
                }
                let (vals, status) = self.cal.apply_calibrated(raw, se.status, ev.timestamp);
                pod.kind = QSH_EVENT_VEC3;
                pod.data[0] = vals[0];
                pod.data[1] = vals[1];
                pod.data[2] = vals[2];
                pod.data_len = 3;
                pod.status = status as i8;
            }
            DecodeProfile::AccelUncal | DecodeProfile::GyroUncal | DecodeProfile::MagUncal => {
                if ev.msg_id != MSGID_STD_SENSOR_EVENT {
                    return false;
                }
                let Ok(se) = pb::decode_std_sensor_event(ev.payload) else {
                    return false;
                };
                if se.data_len < 3 {
                    return false;
                }
                let raw = [se.data[0], se.data[1], se.data[2]];
                let uncal = self.cal.apply_uncalibrated(raw, ev.timestamp);
                pod.kind = QSH_EVENT_UNCAL;
                pod.data[..6].copy_from_slice(&uncal);
                pod.data_len = 6;
                pod.status = se.status as i8;
            }
            DecodeProfile::Ori => {
                if ev.msg_id != MSGID_STD_SENSOR_EVENT {
                    return false;
                }
                let Ok(se) = pb::decode_std_sensor_event(ev.payload) else {
                    return false;
                };
                if se.data_len < 3 {
                    return false;
                }
                pod.kind = QSH_EVENT_VEC3;
                pod.data[..3].copy_from_slice(&se.data[..3]);
                pod.data_len = 3;
                pod.status = se.status as i8;
            }
            DecodeProfile::Gravity => {
                if ev.msg_id != MSGID_STD_SENSOR_EVENT {
                    return false;
                }
                let Ok(se) = pb::decode_std_sensor_event(ev.payload) else {
                    return false;
                };
                if se.data_len < 3 {
                    return false;
                }
                pod.kind = QSH_EVENT_VEC3;
                pod.data[..3].copy_from_slice(&se.data[..3]);
                pod.data_len = 3;
                pod.status = se.status as i8;
            }
            DecodeProfile::LinearAcceleration => {
                if ev.msg_id != MSGID_STD_SENSOR_EVENT {
                    return false;
                }
                let Ok(se) = pb::decode_std_sensor_event(ev.payload) else {
                    return false;
                };
                if se.data_len < 6 {
                    return false;
                }
                pod.kind = QSH_EVENT_VEC3;
                pod.data[..3].copy_from_slice(&se.data[3..6]);
                pod.data_len = 3;
                pod.status = se.status as i8;
            }
            DecodeProfile::RotvAppendNeg1 => {
                if ev.msg_id != MSGID_STD_SENSOR_EVENT {
                    return false;
                }
                let Ok(se) = pb::decode_std_sensor_event(ev.payload) else {
                    return false;
                };
                if se.data_len < 4 {
                    return false;
                }
                pod.kind = QSH_EVENT_DATA_F32;
                pod.data[..4].copy_from_slice(&se.data[..4]);
                pod.data[4] = -1.0;
                pod.data_len = 5;
                pod.status = se.status as i8;
            }
            DecodeProfile::GameRv => {
                if ev.msg_id != MSGID_STD_SENSOR_EVENT {
                    return false;
                }
                let Ok(se) = pb::decode_std_sensor_event(ev.payload) else {
                    return false;
                };
                if se.data_len < 4 {
                    return false;
                }
                pod.kind = QSH_EVENT_VEC4;
                pod.data[..4].copy_from_slice(&se.data[..4]);
                pod.data_len = 4;
                pod.status = se.status as i8;
            }
            DecodeProfile::AmbientLightStrict => {
                if ev.msg_id != MSGID_STD_SENSOR_EVENT {
                    return false;
                }
                let Ok(se) = pb::decode_std_sensor_event(ev.payload) else {
                    return false;
                };
                // STRICT Xiaomi filter: drop if status != 3 (ACCURACY_HIGH) OR data.len() < 2!
                if se.status != STATUS_ACCURACY_HIGH || se.data_len < 2 {
                    return false;
                }
                pod.kind = QSH_EVENT_DATA_F32;
                pod.data[..se.data_len].copy_from_slice(&se.data[..se.data_len]);
                pod.data_len = se.data_len as u8;
                pod.status = se.status as i8;
            }
            DecodeProfile::AmbientLightRaw | DecodeProfile::StdDataF32 => {
                if ev.msg_id != MSGID_STD_SENSOR_EVENT {
                    return false;
                }
                let Ok(se) = pb::decode_std_sensor_event(ev.payload) else {
                    return false;
                };
                // NO status filter on `ambient_light_raw` (required by `yasvara-alsd`!).
                pod.kind = QSH_EVENT_DATA_F32;
                pod.data[..se.data_len].copy_from_slice(&se.data[..se.data_len]);
                pod.data_len = se.data_len as u8;
                pod.status = se.status as i8;
            }
            DecodeProfile::SigMotion => {
                if ev.msg_id != MSGID_SIG_MOTION_EVENT {
                    return false;
                }
                pod.kind = QSH_EVENT_SCALAR;
                pod.data[0] = 1.0;
                pod.data_len = 1;
                auto_deactivate = true;
            }
            DecodeProfile::StationaryDetect => {
                if ev.msg_id != MSGID_PERSIST_STATIONARY_EVENT {
                    return false;
                }
                pod.kind = QSH_EVENT_SCALAR;
                pod.data[0] = 1.0;
                pod.data_len = 1;
                auto_deactivate = true;
            }
            DecodeProfile::MotionDetect => {
                if ev.msg_id != MSGID_PERSIST_MOTION_EVENT {
                    return false;
                }
                pod.kind = QSH_EVENT_SCALAR;
                pod.data[0] = 1.0;
                pod.data_len = 1;
                auto_deactivate = true;
            }
            DecodeProfile::Tilt => {
                if ev.msg_id != MSGID_TILT_EVENT {
                    return false;
                }
                pod.kind = QSH_EVENT_SCALAR;
                pod.data[0] = 1.0;
                pod.data_len = 1;
            }
            DecodeProfile::StepDetector => {
                if !matches!(
                    ev.msg_id,
                    MSGID_STD_SENSOR_EVENT | MSGID_STEP_EVENT | MSGID_STEP_DETECT_EVENT
                ) {
                    return false;
                }
                pod.kind = QSH_EVENT_SCALAR;
                pod.data[0] = 1.0;
                pod.data_len = 1;
            }
            DecodeProfile::StepCounter => {
                let raw_steps = match ev.msg_id {
                    MSGID_STEP_EVENT | MSGID_STEP_EVENT_CONFIG => {
                        let Ok(c) = pb::decode_step_event(ev.payload) else {
                            return false;
                        };
                        c as u64
                    }
                    MSGID_STD_SENSOR_EVENT => {
                        let Ok(se) = pb::decode_std_sensor_event(ev.payload) else {
                            return false;
                        };
                        if se.data_len == 0 {
                            return false;
                        }
                        se.data[0].max(0.0) as u64
                    }
                    _ => return false,
                };
                let total = self.step_state.update(raw_steps);
                pod.kind = QSH_EVENT_STEP_COUNTER;
                pod.step_count = total;
                pod.data[0] = total as f32;
                pod.data_len = 1;
            }
            DecodeProfile::DeviceOrient => match ev.msg_id {
                MSGID_STD_SENSOR_EVENT => {
                    let Ok(se) = pb::decode_std_sensor_event(ev.payload) else {
                        return false;
                    };
                    if se.data_len == 0 {
                        return false;
                    }
                    pod.kind = QSH_EVENT_SCALAR;
                    pod.data[..se.data_len].copy_from_slice(&se.data[..se.data_len]);
                    pod.data_len = se.data_len as u8;
                    pod.status = se.status as i8;
                }
                MSGID_DEVICE_ORIENT_EVENT => {
                    let Ok(state) = pb::decode_device_orient_event(ev.payload) else {
                        return false;
                    };
                    if state < 0 {
                        return false;
                    }
                    pod.kind = QSH_EVENT_SCALAR;
                    pod.data[0] = state as f32;
                    pod.data_len = 1;
                }
                _ => return false,
            },
            DecodeProfile::Oem1Data
            | DecodeProfile::Oem1Holder
            | DecodeProfile::Oem1PickupWakeup => {
                if ev.msg_id != MSGID_OEM1_DATA {
                    return false;
                }
                let Ok(oem) = pb::decode_oem1_data(ev.payload) else {
                    return false;
                };
                pod.kind = QSH_EVENT_DATA_F32;
                pod.data[..oem.data_len].copy_from_slice(&oem.data[..oem.data_len]);
                pod.data_len = oem.data_len as u8;
                pod.status = oem.status as i8;
                if self.profile == DecodeProfile::Oem1Holder && oem.data_len > 0 {
                    sys::notify_audio_holder_socket(oem.data[0]);
                }
                if self.profile == DecodeProfile::Oem1PickupWakeup {
                    if pod.data_len == 0 {
                        pod.data[0] = 1.0;
                        pod.data_len = 1;
                    }
                    auto_deactivate = true;
                }
            }
            DecodeProfile::Oem2NonUi => {
                if ev.msg_id != MSGID_OEM2_DATA && ev.msg_id != MSGID_OEM_FOD_EVENT {
                    return false;
                }
                let Ok(oem) = pb::decode_oem2_data(ev.payload) else {
                    return false;
                };
                pod.kind = QSH_EVENT_DATA_F32;
                pod.data[..oem.data_len].copy_from_slice(&oem.data[..oem.data_len]);
                pod.data_len = oem.data_len as u8;
                pod.status = oem.status as i8;
            }
            DecodeProfile::Oem2Pocket => {
                if ev.msg_id != MSGID_OEM_POCKET_EVENT && ev.msg_id != MSGID_OEM2_DATA {
                    return false;
                }
                let Ok(oem) = pb::decode_oem2_data(ev.payload) else {
                    return false;
                };
                if oem.data_len == 0 {
                    return false;
                }
                pod.kind = QSH_EVENT_DATA_F32;
                pod.data[..oem.data_len].copy_from_slice(&oem.data[..oem.data_len]);
                // Verified Xiaomi `oem_pocket` quirk: remap `0.0f -> 5.0f`!
                if pod.data[0] == 0.0 {
                    pod.data[0] = 5.0;
                }
                pod.data_len = oem.data_len as u8;
                pod.status = oem.status as i8;
            }
            DecodeProfile::Dbtap => match ev.msg_id {
                MSGID_OEM1_DATA => {
                    let Ok(oem) = pb::decode_oem1_data(ev.payload) else {
                        return false;
                    };
                    pod.kind = QSH_EVENT_DATA_F32;
                    pod.data[..oem.data_len].copy_from_slice(&oem.data[..oem.data_len]);
                    pod.data_len = oem.data_len as u8;
                    pod.status = oem.status as i8;
                }
                MSGID_DBTAP_DATA_EVENT => {
                    // Phase 1 clean decode (verifies wire framing cleanly without CNN bloat).
                    let _ = pb::decode_dbtap_data_event(ev.payload);
                    return false;
                }
                _ => return false,
            },
            DecodeProfile::HarEqm => {
                if ev.msg_id != MSGID_EQM_HAR_EVENT && ev.msg_id != MSGID_STD_SENSOR_EVENT {
                    return false;
                }
                let Ok(se) = pb::decode_eqm_har_event(ev.payload) else {
                    return false;
                };
                pod.kind = QSH_EVENT_DATA_F32;
                pod.data[..se.data_len].copy_from_slice(&se.data[..se.data_len]);
                pod.data_len = se.data_len as u8;
                pod.status = se.status as i8;
            }
            DecodeProfile::ActivityRec => {
                if ev.msg_id != MSGID_AR_EVENT {
                    return false;
                }
                let Ok(ar) = pb::decode_ar_event(ev.payload) else {
                    return false;
                };
                pod.kind = QSH_EVENT_DATA_F32;
                for i in 0..ar.states_len {
                    pod.data[i] = ar.states[i] as f32;
                }
                pod.data_len = ar.states_len as u8;
            }
            DecodeProfile::OisManager => {
                if ev.msg_id != MSGID_OIS_MANAGER_EVENT {
                    return false;
                }
                let Ok(ois) = pb::decode_ois_manager_event(ev.payload) else {
                    return false;
                };
                pod.kind = QSH_EVENT_DATA_F32;
                pod.data[..ois.data_len].copy_from_slice(&ois.data[..ois.data_len]);
                pod.data_len = ois.data_len as u8;
            }
        }

        // Strict per-sensor monotonicity check (CTS requirement)
        if !self.mono.accept(pod.timestamp) {
            return false;
        }

        // NEON 64-byte ON_CHANGE payload deduplication (exact u64 check for StepCounter)
        if self.is_on_change() {
            if self.profile == DecodeProfile::StepCounter {
                if self.has_last_payload && pod.step_count == self.last_step_count {
                    return false;
                }
                self.last_step_count = pod.step_count;
                self.has_last_payload = true;
            } else {
                if self.has_last_payload && simd::float16_payload_eq(&pod.data, &self.last_payload)
                {
                    return false;
                }
                self.last_payload = pod.data;
                self.has_last_payload = true;
            }
        }

        out.push(pod);
        auto_deactivate
    }

    /// Emits a standard 3-event `ADDITIONAL_INFO` temperature frame (`BEGIN`, `INTERNAL_TEMPERATURE`, `END`)
    /// paired to `gyro` / `gyro_uncal`.
    pub fn emit_temperature_additional_info(
        &self,
        temp_celsius: f32,
        boottime_ns: i64,
        out: &mut Vec<QshEventPod>,
    ) {
        let mut temp_data = [0.0f32; 16];
        temp_data[0] = temp_celsius;

        out.push(QshEventPod {
            timestamp: boottime_ns,
            sensor_handle: self.info.handle,
            sensor_type: SENSOR_TYPE_ADDITIONAL_INFO,
            data: [0.0; 16],
            step_count: 0,
            aux_u32: AINFO_BEGIN,
            kind: QSH_EVENT_ADDITIONAL_INFO,
            status: 0,
            is_wakeup: self.is_wakeup as u8,
            data_len: 0,
        });
        out.push(QshEventPod {
            timestamp: boottime_ns,
            sensor_handle: self.info.handle,
            sensor_type: SENSOR_TYPE_ADDITIONAL_INFO,
            data: temp_data,
            step_count: 0,
            aux_u32: AINFO_INTERNAL_TEMPERATURE,
            kind: QSH_EVENT_ADDITIONAL_INFO,
            status: 0,
            is_wakeup: self.is_wakeup as u8,
            data_len: 1,
        });
        out.push(QshEventPod {
            timestamp: boottime_ns,
            sensor_handle: self.info.handle,
            sensor_type: SENSOR_TYPE_ADDITIONAL_INFO,
            data: [0.0; 16],
            step_count: 0,
            aux_u32: AINFO_END,
            kind: QSH_EVENT_ADDITIONAL_INFO,
            status: 0,
            is_wakeup: self.is_wakeup as u8,
            data_len: 0,
        });
    }
}

/// Builds the complete Android SubHAL sensor catalog from discovered ADSP sensors + attributes.
///
/// Enforces EVERY rule from `qsh_spec.md` §4:
/// - Exact handle formula (`compute_qsh_handle`)
/// - Wakeup-continuous exclusion
/// - `pickup Wakeup` (`flags = 0x5`, `minDelay = -1`, ready for `HalProxy::patchXiaomiPickupSensor`)
/// - `gyro` / `gyro_uncal` `ADDITIONAL_INFO` flag (`0x40`) when `sensor_temperature` is present
/// - Direct channel bits (`0x0F80`) strictly cleared
/// - `oem_step_detector` / `oem_step_counter` preferred over `pedometer`
pub fn build_catalog_from_discovered(discovered: &[DiscoveredAdspSensor]) -> Vec<SensorEntry> {
    let mut by_type: HashMap<&str, Vec<&DiscoveredAdspSensor>> = HashMap::new();
    for d in discovered {
        if !d.attrs.available || d.attrs.hlos_incompatible {
            continue;
        }
        let dt = if !d.data_type.is_empty() {
            d.data_type.as_str()
        } else {
            d.attrs.data_type.as_str()
        };
        if !dt.is_empty() {
            by_type.entry(dt).or_default().push(d);
        }
    }

    let has_oem_step_det = by_type.contains_key("oem_step_detector");
    let has_oem_step_cnt = by_type.contains_key("oem_step_counter");
    let temp_suid = by_type
        .get("sensor_temperature")
        .and_then(|v| v.first())
        .map(|s| s.suid);
    let mag_filter_enabled = sys::get_property_bool("persist.vendor.sensors.enable.mag_filter", false);

    let templates = sensor_templates(has_oem_step_det, has_oem_step_cnt);
    let mut entries = Vec::with_capacity(72);
    let mut seen_handles: HashSet<i32> = HashSet::with_capacity(72);

    for tmpl in &templates {
        let Some(adsp_list) = by_type.get(tmpl.adsp_type) else {
            continue;
        };
        let cal_suid = tmpl
            .cal_datatype
            .and_then(|dt| by_type.get(dt))
            .and_then(|v| v.first())
            .map(|s| s.suid);

        for adsp in adsp_list {
            let wake_modes: &[bool] = match tmpl.wake_policy {
                WakeVariantPolicy::NonWakeupOnly => &[false],
                WakeVariantPolicy::WakeupOnly => &[true],
                WakeVariantPolicy::Both => &[false, true],
            };

            for &wakeup in wake_modes {
                let mut report_mode = tmpl.report_mode_flag;
                let mut profile = tmpl.profile;
                let mut fifo_max = tmpl.fifo_max;
                let mut fifo_rsv = tmpl.fifo_rsv;

                // `pickup Wakeup`: clean one-shot | wakeup (`flags = 0x5`) for `HalProxy::patchXiaomiPickupSensor`
                if tmpl.pickup_oneshot_wakeup && wakeup {
                    report_mode = SENSOR_FLAG_ONE_SHOT_MODE;
                    profile = DecodeProfile::Oem1PickupWakeup;
                    fifo_max = 0;
                    fifo_rsv = 0;
                }

                let mut flags = report_mode | if wakeup { SENSOR_FLAG_WAKE_UP } else { 0 };
                if tmpl.pair_sensor_temp && temp_suid.is_some() {
                    flags |= SENSOR_FLAG_ADDITIONAL_INFO;
                }
                // Direct channel cleanly disabled (Phase 1: zero libadsprpc.so dependency).
                flags &= !DIRECT_CHANNEL_FLAGS_MASK;

                // Stock `sensors_hal::init_sensors` filter: drop all wakeup continuous sensors.
                if is_excluded_wakeup_continuous(flags) {
                    continue;
                }

                let handle = compute_qsh_handle(tmpl.android_type, adsp.attrs.hw_id, wakeup);
                if handle <= 0 || !seen_handles.insert(handle) {
                    continue;
                }

                let (min_delay, max_delay) = compute_delays(&adsp.attrs, report_mode);
                let max_range = tmpl.override_max_range.unwrap_or_else(|| {
                    adsp.attrs
                        .selected_range
                        .map(|(_, hi)| hi)
                        .or_else(|| {
                            adsp.attrs
                                .ranges
                                .iter()
                                .map(|(_, hi)| *hi)
                                .reduce(f32::max)
                        })
                        .unwrap_or(1.0)
                });
                let resolution = tmpl.override_resolution.unwrap_or_else(|| {
                    adsp.attrs
                        .selected_resolution
                        .or_else(|| adsp.attrs.resolutions.first().copied())
                        .unwrap_or(0.01)
                });
                let power_ma = adsp
                    .attrs
                    .active_current_ua
                    .iter()
                    .copied()
                    .max()
                    .unwrap_or(0) as f32
                    / 1000.0;

                let name = format_sensor_name(tmpl, &adsp.attrs, wakeup);
                let vendor = if adsp.attrs.vendor.is_empty() {
                    "Qualcomm"
                } else {
                    adsp.attrs.vendor.as_str()
                };

                let mut info = QshSensorInfoPod {
                    handle,
                    sensor_type: tmpl.android_type,
                    version: adsp.attrs.version.max(1),
                    min_delay,
                    max_delay,
                    fifo_reserved_event_count: fifo_rsv,
                    fifo_max_event_count: fifo_max,
                    flags,
                    max_range,
                    resolution,
                    power: power_ma,
                    ..Default::default()
                };
                info.set_name(&name);
                info.set_vendor(vendor);
                info.set_type_as_string(tmpl.string_type);
                info.set_required_permission(tmpl.permission);

                let stream_type = if report_mode == SENSOR_FLAG_CONTINUOUS_MODE {
                    STREAM_TYPE_STREAMING
                } else if adsp.attrs.stream_type == STREAM_TYPE_SINGLE_OUTPUT {
                    STREAM_TYPE_SINGLE_OUTPUT
                } else {
                    STREAM_TYPE_ON_CHANGE
                };
                let resampling = tmpl.force_resampling_if_phys
                    && adsp.attrs.physical_sensor
                    && stream_type == STREAM_TYPE_STREAMING;

                entries.push(SensorEntry {
                    info,
                    suid: adsp.suid,
                    adsp_type: tmpl.adsp_type.to_owned(),
                    profile,
                    stream_type,
                    is_wakeup: wakeup,
                    resampling,
                    force_batch_period_zero: tmpl.force_batch_period_zero,
                    clamp_max_period_ns: tmpl.clamp_max_period_ns,
                    cal_suid,
                    temp_suid: if tmpl.pair_sensor_temp {
                        temp_suid
                    } else {
                        None
                    },
                    active: false,
                    sample_period_ns: 0,
                    max_report_latency_ns: 0,
                    pending_flushes: 0,
                    mono: MonotonicGuard::new(),
                    has_last_payload: false,
                    last_payload: [0.0; 16],
                    last_step_count: 0,
                    cal: CalibrationState::default(),
                    step_state: StepCounterState::default(),
                    mag_filter: MagFilterState::default(),
                    mag_filter_enabled: profile == DecodeProfile::MagCal && mag_filter_enabled,
                    main_sock: None,
                    cal_sock: None,
                    temp_sock: None,
                });
            }
        }
    }

    entries.sort_by_key(|e| e.info.handle);
    entries
}

fn compute_delays(attrs: &ParsedAttributes, report_mode: u32) -> (i32, i32) {
    match report_mode {
        SENSOR_FLAG_ONE_SHOT_MODE => (-1, 0),
        SENSOR_FLAG_ON_CHANGE_MODE | SENSOR_FLAG_SPECIAL_REPORTING_MODE => (0, 0),
        _ => {
            let mut valid_rates: Vec<f32> = attrs
                .rates
                .iter()
                .copied()
                .filter(|r| r.is_finite() && *r > 0.0)
                .collect();
            if valid_rates.is_empty() {
                return (5_000, 1_000_000);
            }
            valid_rates.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
            let min_rate = valid_rates[0];
            let max_rate = *valid_rates.last().unwrap_or(&min_rate);
            let min_delay = (1_000_000.0f64 / max_rate as f64).ceil() as i32;
            let mut max_delay = if attrs.physical_sensor {
                1_000_000
            } else {
                (1_000_000.0f64 / min_rate as f64).ceil() as i32
            };
            if max_delay < min_delay {
                max_delay = min_delay;
            }
            (min_delay.max(1), max_delay)
        }
    }
}

fn format_sensor_name(tmpl: &SensorTemplate, attrs: &ParsedAttributes, wakeup: bool) -> String {
    if !wakeup {
        if let Some(ov) = tmpl.override_name_nw {
            return ov.to_owned();
        }
    } else if let Some(ov) = tmpl.override_name_w {
        return ov.to_owned();
    }

    let base = if attrs.name.is_empty() {
        tmpl.adsp_type
    } else {
        attrs.name.as_str()
    };
    let wake_str = if wakeup { "Wakeup" } else { "Non-wakeup" };
    match tmpl.android_type {
        1 => format!("{base} Accelerometer {wake_str}"),
        2 => format!("{base} Magnetometer {wake_str}"),
        3 => format!("{base} Orientation {wake_str}"),
        4 => format!("{base} Gyroscope {wake_str}"),
        5 => format!("{base} Ambient Light {wake_str}"),
        9 => format!("{base} Gravity {wake_str}"),
        11 => format!("{base} Rotation Vector {wake_str}"),
        14 => format!("{base} Magnetometer Uncalibrated {wake_str}"),
        15 => format!("{base} Game Rotation Vector {wake_str}"),
        16 => format!("{base} Gyroscope Uncalibrated {wake_str}"),
        17 => format!("{base} Significant Motion {wake_str}"),
        18 => format!("{base} Step Detector {wake_str}"),
        19 => format!("{base} Step Counter {wake_str}"),
        20 => format!("{base} GeoMag Rotation Vector {wake_str}"),
        22 => format!("{base} Tilt Detector {wake_str}"),
        27 => format!("{base} Device Orientation {wake_str}"),
        35 => format!("{base} Accelerometer Uncalibrated {wake_str}"),
        _ => format!("{base} {wake_str}"),
    }
}

// ============================================================================
// Fast Parallel ADSP Discovery (~25 ms, ZERO wwan wait, ZERO blind sleep)
// ============================================================================

/// Discovers all ADSP sensors and fetches their attributes in parallel over a single QRTR socket.
pub fn discover_adsp_sensors(timeout_ms: i32) -> (Option<QrtrEndpoint>, Vec<DiscoveredAdspSensor>) {
    let sock = match QrtrSocket::open(false) {
        Ok(s) => s,
        Err(e) => {
            crate::qlog_e!("discovery socket open failed: errno={e}");
            return (None, Vec::new());
        }
    };

    let ep = match qmi_sns::discover_sns_server_blocking(&sock, None, timeout_ms) {
        Ok(ep) => ep,
        Err(e) => {
            crate::qlog_e!("QRTR SNS_CLIENT_SVC (0x0190) discovery failed: errno={e}");
            return (None, Vec::new());
        }
    };
    crate::qlog_i!("discovered ADSP SNS_CLIENT_SVC at node={} port={}", ep.node, ep.port);

    let known_set: HashSet<&'static str> = KNOWN_ADSP_DATATYPES.iter().copied().collect();
    const CORE_DATATYPES: &[&str] = &[
        "accel",
        "gyro",
        "mag",
        "ambient_light",
        "gravity",
        "akm_rotv",
        "oem_step_counter",
    ];
    let mut recv_buf = vec![0u8; QRTR_RECV_BUF_SIZE];
    let mut pb_buf = [0u8; 256];

    // Step 1: Subscribe to all 47 known ADSP datatypes with `register_updates = true`
    // (excludes modem-coupled `wwan`). When ADSP is already warm, all 47 SUIDs arrive in
    // ~10 ms; during cold boot while ADSP is parsing registry via sscrpcd, ADSP pushes
    // each `sns_suid_event` the instant that driver initializes (100% event-driven).
    let mut resolved_suids: HashMap<SensorUid, String> = HashMap::with_capacity(64);
    let mut resolved_dts: HashSet<String> = HashSet::with_capacity(KNOWN_ADSP_DATATYPES.len());

    let drain_suids = |sock: &QrtrSocket,
                       recv_buf: &mut [u8],
                       resolved_suids: &mut HashMap<SensorUid, String>,
                       resolved_dts: &mut HashSet<String>|
     -> bool {
        let mut got_new = false;
        loop {
            let (len, from) = match sock.recv_from(recv_buf, true) {
                Ok(v) => v,
                Err(_) => break,
            };
            if from.sq_port == QRTR_PORT_CTRL {
                continue;
            }
            if let Some(ind) = qmi_sns::decode_sns_client_ind(&recv_buf[..len]) {
                let _ = pb::visit_client_event_msg(ind.pb_payload, |_suid, ev| {
                    if ev.msg_id == MSGID_SUID_EVENT {
                        if let Ok(se) = pb::decode_suid_event(ev.payload) {
                            if known_set.contains(se.data_type.as_str()) && !se.suids.is_empty() {
                                if resolved_dts.insert(se.data_type.clone()) {
                                    got_new = true;
                                }
                                for s in se.suids {
                                    if !s.is_zero() {
                                        resolved_suids.insert(s, se.data_type.clone());
                                    }
                                }
                            }
                        }
                    }
                });
            }
        }
        got_new
    };

    for (i, &dt) in KNOWN_ADSP_DATATYPES.iter().enumerate() {
        if let Ok(n) = pb::encode_suid_request_msg(dt, true, false, &mut pb_buf) {
            let _ = sock.send_sns_req(ep, &pb_buf[..n], false);
        }
        if (i & 7) == 7 {
            let _ = drain_suids(&sock, &mut recv_buf, &mut resolved_suids, &mut resolved_dts);
        }
    }
    let _ = drain_suids(&sock, &mut recv_buf, &mut resolved_suids, &mut resolved_dts);

    let suid_start_ms = sys::clock_boottime_ns() / 1_000_000;
    let mut last_new_ms = suid_start_ms;
    let mut pfd = sys::PollFd {
        fd: sock.as_raw_fd(),
        events: sys::POLLIN,
        revents: 0,
    };

    while resolved_dts.len() < KNOWN_ADSP_DATATYPES.len() {
        let now_ms = sys::clock_boottime_ns() / 1_000_000;
        let rem_total = 5_000 - (now_ms - suid_start_ms);
        if rem_total <= 0 {
            break;
        }
        let core_ready = CORE_DATATYPES.iter().all(|&dt| resolved_dts.contains(dt));
        let poll_ms = if core_ready {
            let rem_idle = 150 - (now_ms - last_new_ms);
            if rem_idle <= 0 {
                break;
            }
            rem_total.min(rem_idle) as i32
        } else {
            rem_total.min(200) as i32
        };

        pfd.revents = 0;
        // SAFETY: `pfd` is a valid single-element PollFd.
        let rc = unsafe { sys::poll(&mut pfd, 1, poll_ms) };
        if rc < 0 {
            if sys::last_errno() == sys::EINTR {
                continue;
            }
            break;
        }
        if rc > 0 && drain_suids(&sock, &mut recv_buf, &mut resolved_suids, &mut resolved_dts) {
            last_new_ms = sys::clock_boottime_ns() / 1_000_000;
        }
    }

    // Step 2: Parallel `SNS_STD_ATTR_REQ` for every resolved SUID (draining while sending).
    let mut pending_attrs: HashSet<SensorUid> = resolved_suids.keys().copied().collect();
    let mut attrs_map: HashMap<SensorUid, ParsedAttributes> =
        HashMap::with_capacity(pending_attrs.len());

    let drain_attrs = |sock: &QrtrSocket,
                       recv_buf: &mut [u8],
                       pending_attrs: &mut HashSet<SensorUid>,
                       attrs_map: &mut HashMap<SensorUid, ParsedAttributes>| {
        loop {
            let (len, from) = match sock.recv_from(recv_buf, true) {
                Ok(v) => v,
                Err(_) => break,
            };
            if from.sq_port == QRTR_PORT_CTRL {
                continue;
            }
            if let Some(ind) = qmi_sns::decode_sns_client_ind(&recv_buf[..len]) {
                let _ = pb::visit_client_event_msg(ind.pb_payload, |suid, ev| {
                    if ev.msg_id == MSGID_STD_ATTR_EVENT {
                        if let Ok(attrs) = pb::decode_std_attr_event(ev.payload) {
                            pending_attrs.remove(&suid);
                            attrs_map.insert(suid, attrs);
                        }
                    }
                });
            }
        }
    };

    let suids_vec: Vec<SensorUid> = pending_attrs.iter().copied().collect();
    for (i, &suid) in suids_vec.iter().enumerate() {
        if let Ok(n) = pb::encode_attr_request_msg(suid, &mut pb_buf) {
            let _ = sock.send_sns_req(ep, &pb_buf[..n], true);
        }
        if (i & 7) == 7 {
            drain_attrs(&sock, &mut recv_buf, &mut pending_attrs, &mut attrs_map);
        }
    }
    drain_attrs(&sock, &mut recv_buf, &mut pending_attrs, &mut attrs_map);

    if !pending_attrs.is_empty() {
        collect_events(&sock, &mut recv_buf, 1_200, 150, |ind_pb| {
            let _ = pb::visit_client_event_msg(ind_pb, |suid, ev| {
                if ev.msg_id == MSGID_STD_ATTR_EVENT {
                    if let Ok(attrs) = pb::decode_std_attr_event(ev.payload) {
                        pending_attrs.remove(&suid);
                        attrs_map.insert(suid, attrs);
                    }
                }
            });
            !pending_attrs.is_empty()
        });
    }

    crate::qlog_i!(
        "QSH discovery: resolved {}/{} datatypes ({} SUIDs), {} attrs",
        resolved_dts.len(),
        KNOWN_ADSP_DATATYPES.len(),
        resolved_suids.len(),
        attrs_map.len()
    );

    let mut discovered = Vec::with_capacity(attrs_map.len());
    for (suid, attrs) in attrs_map {
        let mut dt = resolved_suids.get(&suid).cloned().unwrap_or_default();
        if dt.is_empty() && !attrs.data_type.is_empty() {
            dt = attrs.data_type.clone();
        }
        if known_set.contains(dt.as_str()) {
            let _ = ATTRID_TYPE;
            discovered.push(DiscoveredAdspSensor {
                data_type: dt,
                suid,
                attrs,
            });
        }
    }

    (Some(ep), discovered)
}

/// Polls a non-blocking QRTR socket for indication bursts until `max_total_ms` expires or
/// `idle_after_event_ms` elapses after the most recent indication.
fn collect_events<F>(
    sock: &QrtrSocket,
    recv_buf: &mut [u8],
    max_total_ms: i64,
    idle_after_event_ms: i64,
    mut on_ind: F,
) where
    F: FnMut(&[u8]) -> bool,
{
    let start_ms = sys::clock_boottime_ns() / 1_000_000;
    let mut last_event_ms: Option<i64> = None;
    let mut pfd = sys::PollFd {
        fd: sock.as_raw_fd(),
        events: sys::POLLIN,
        revents: 0,
    };

    loop {
        let now_ms = sys::clock_boottime_ns() / 1_000_000;
        let rem_total = max_total_ms - (now_ms - start_ms);
        if rem_total <= 0 {
            break;
        }
        let timeout = match last_event_ms {
            Some(t) => {
                let rem_idle = idle_after_event_ms - (now_ms - t);
                if rem_idle <= 0 {
                    break;
                }
                rem_total.min(rem_idle) as i32
            }
            None => rem_total as i32,
        };

        pfd.revents = 0;
        // SAFETY: `pfd` is a valid single-element PollFd.
        let rc = unsafe { sys::poll(&mut pfd, 1, timeout) };
        if rc <= 0 {
            if rc < 0 && sys::last_errno() == sys::EINTR {
                continue;
            }
            break;
        }

        let mut keep_waiting = true;
        loop {
            let (len, from) = match sock.recv_from(recv_buf, true) {
                Ok(v) => v,
                Err(e) if e == sys::EAGAIN || e == sys::EINTR => break,
                Err(_) => return,
            };
            if from.sq_port == QRTR_PORT_CTRL {
                continue;
            }
            if let Some(ind) = qmi_sns::decode_sns_client_ind(&recv_buf[..len]) {
                last_event_ms = Some(sys::clock_boottime_ns() / 1_000_000);
                if !on_ind(ind.pb_payload) {
                    keep_waiting = false;
                }
            }
        }
        if !keep_waiting {
            break;
        }
    }
}

// ============================================================================
// Single-Epoll SubHAL Runtime Manager (`sensors.qsh.so` core)
// ============================================================================

pub type SubHalPostEventsFn =
    unsafe extern "C" fn(ctx: *mut c_void, events: *const QshEventPod, count: usize, wakeup: u8);

struct SubHalInner {
    state: Mutex<ManagerState>,
    time_sync: TimeSync,
    stop: AtomicBool,
    epoll_fd: OwnedFd,
    wake_fd: EventFd,
    ctrl_sock: Option<QrtrSocket>,
}

struct ManagerState {
    sensors: Vec<SensorEntry>,
    handle_to_idx: HashMap<i32, usize>,
    adsp_ep: Option<QrtrEndpoint>,
    post_cb: Option<SubHalPostEventsFn>,
    post_ctx: usize,
    init_time_ms: u64,
    ssr_count: u64,
}

/// Complete SubHAL V2.1 manager owning discovery, sensor catalog, and single epoll thread.
pub struct QshSubHalManager {
    inner: Arc<SubHalInner>,
    worker: Mutex<Option<JoinHandle<()>>>,
}

impl QshSubHalManager {
    pub fn new() -> Self {
        let t0 = sys::clock_boottime_ns();
        let time_sync = TimeSync::new();

        // Fast parallel discovery (<30 ms when ADSP is up, event-driven wait on cold boot)
        let (adsp_ep, discovered) = discover_adsp_sensors(10_000);
        let sensors = build_catalog_from_discovered(&discovered);
        let mut handle_to_idx = HashMap::with_capacity(sensors.len());
        for (idx, s) in sensors.iter().enumerate() {
            handle_to_idx.insert(s.info.handle, idx);
        }
        let init_ms = ((sys::clock_boottime_ns() - t0).max(0) / 1_000_000) as u64;
        crate::qlog_i!(
            "QSH SubHAL initialized {} sensors from {} ADSP entries in {} ms",
            sensors.len(),
            discovered.len(),
            init_ms
        );

        // SAFETY: `epoll_create1` with `EPOLL_CLOEXEC`.
        let ep_raw = unsafe { sys::epoll_create1(sys::EPOLL_CLOEXEC) };
        let epoll_fd = OwnedFd::from_raw(ep_raw).expect("epoll_create1 failed");
        let wake_fd = EventFd::new().expect("eventfd failed");

        add_epoll_fd(epoll_fd.as_raw(), wake_fd.as_raw_fd(), EPOLL_TAG_WAKE);

        // Dedicated SSR monitor QRTR control socket in the same epoll loop
        let ctrl_sock = match QrtrSocket::open(true) {
            Ok(sock) => {
                let _ = sock.new_lookup(SNS_CLIENT_SVC_ID, 0);
                add_epoll_fd(epoll_fd.as_raw(), sock.as_raw_fd(), EPOLL_TAG_CTRL);
                Some(sock)
            }
            Err(_) => None,
        };

        let inner = Arc::new(SubHalInner {
            state: Mutex::new(ManagerState {
                sensors,
                handle_to_idx,
                adsp_ep,
                post_cb: None,
                post_ctx: 0,
                init_time_ms: init_ms,
                ssr_count: 0,
            }),
            time_sync,
            stop: AtomicBool::new(false),
            epoll_fd,
            wake_fd,
            ctrl_sock,
        });

        let w_inner = Arc::clone(&inner);
        let handle = thread::Builder::new()
            .name("yasvara-qsh-ep".to_owned())
            .spawn(move || subhal_epoll_loop(w_inner))
            .ok();

        Self {
            inner,
            worker: Mutex::new(handle),
        }
    }

    pub fn initialize(&self, post_cb: Option<SubHalPostEventsFn>, user_ctx: *mut c_void) -> i32 {
        let mut st = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
        // Reset any previously active sensors on framework restart (HAL 2.1 requirement).
        let ep = st.adsp_ep;
        let epfd = self.inner.epoll_fd.as_raw();
        for s in &mut st.sensors {
            if s.active {
                deactivate_entry_locked(epfd, ep, s);
            }
        }
        st.post_cb = post_cb;
        st.post_ctx = user_ctx as usize;
        self.inner.time_sync.sync_now();
        0
    }

    pub fn sensors_count(&self) -> usize {
        self.inner
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .sensors
            .len()
    }

    pub fn copy_sensors_list(&self, out: &mut [QshSensorInfoPod]) -> usize {
        let st = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
        let n = st.sensors.len().min(out.len());
        for (dst, src) in out.iter_mut().zip(st.sensors.iter()).take(n) {
            *dst = src.info;
        }
        n
    }

    pub fn batch(&self, handle: i32, sampling_period_ns: i64, max_report_latency_ns: i64) -> i32 {
        if sampling_period_ns < 0 || max_report_latency_ns < 0 {
            return -sys::EINVAL;
        }
        let mut st = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
        let Some(&idx) = st.handle_to_idx.get(&handle) else {
            return -sys::EINVAL;
        };
        let ep = st.adsp_ep;
        let entry = &mut st.sensors[idx];
        let clamped_sp = entry.compute_clamped_period_ns(sampling_period_ns);
        let changed = entry.sample_period_ns != clamped_sp
            || entry.max_report_latency_ns != max_report_latency_ns;
        entry.sample_period_ns = clamped_sp;
        entry.max_report_latency_ns = max_report_latency_ns;

        if entry.active && changed {
            if let (Some(ep), Some(sock)) = (ep, entry.main_sock.as_ref()) {
                let mut pb_buf = [0u8; 256];
                if let Ok(n) = entry.encode_config_request(&mut pb_buf) {
                    let _ = sock.send_sns_req(ep, &pb_buf[..n], true);
                }
            }
        }
        0
    }

    pub fn activate(&self, handle: i32, enabled: bool) -> i32 {
        let mut st = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
        let Some(&idx) = st.handle_to_idx.get(&handle) else {
            return -sys::EINVAL;
        };
        let ep = st.adsp_ep;
        let epfd = self.inner.epoll_fd.as_raw();
        let entry = &mut st.sensors[idx];

        if entry.active == enabled {
            return 0;
        }

        if enabled {
            entry.active = true;
            entry.has_last_payload = false;
            entry.pending_flushes = 0;
            entry.mag_filter.reset();
            if entry.profile == DecodeProfile::StepCounter {
                entry.step_state.on_activate();
            }
            if let Some(ep) = ep {
                if let Err(e) = activate_entry_locked(epfd, idx, ep, entry) {
                    entry.active = false;
                    return -e;
                }
            }
            self.inner.wake_fd.signal();
        } else {
            deactivate_entry_locked(epfd, ep, entry);
            self.inner.wake_fd.signal();
        }
        0
    }

    pub fn flush(&self, handle: i32) -> i32 {
        let mut st = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
        let Some(&idx) = st.handle_to_idx.get(&handle) else {
            return -sys::EINVAL;
        };
        let ep = st.adsp_ep;
        let entry = &mut st.sensors[idx];
        // One-shot sensors or inactive sensors MUST return BAD_VALUE (-22) per Android HAL 2.1 spec.
        if entry.is_one_shot() || !entry.active {
            return -sys::EINVAL;
        }
        entry.pending_flushes = entry.pending_flushes.saturating_add(1);
        if let (Some(ep), Some(sock)) = (ep, entry.main_sock.as_ref()) {
            let mut pb_buf = [0u8; 128];
            if let Ok(n) = pb::encode_flush_request_msg(entry.suid, entry.is_wakeup, &mut pb_buf) {
                if sock.send_sns_req(ep, &pb_buf[..n], false).is_err() {
                    return -sys::ENODEV;
                }
            }
        }
        0
    }

    pub fn debug_dump(&self, arg: &str) -> String {
        match arg.trim() {
            "open" => sys::set_verbose_logging(true),
            "close" => sys::set_verbose_logging(false),
            _ => {}
        }
        let st = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
        let active_count = st.sensors.iter().filter(|s| s.active).count();
        let mut out = format!(
            "Yasvara QSH SubHAL (Spec 0 Rust + NEON-128)\n\
             init_time_ms={} sensors={} active={} ssr_count={} qtimer_freq={} offset_ns={} resyncs={}\n",
            st.init_time_ms,
            st.sensors.len(),
            active_count,
            st.ssr_count,
            self.inner.time_sync.cntfrq(),
            self.inner.time_sync.offset_ns(),
            self.inner.time_sync.resync_count(),
        );
        for s in &st.sensors {
            if s.active {
                let name_len = simd::find_first_nul(&s.info.name);
                let name = core::str::from_utf8(&s.info.name[..name_len]).unwrap_or("?");
                out.push_str(&format!(
                    "  [ACTIVE] handle=0x{:04x} type={} name=\"{}\" sp_ns={} lat_ns={} flushes={}\n",
                    s.info.handle,
                    s.info.sensor_type,
                    name,
                    s.sample_period_ns,
                    s.max_report_latency_ns,
                    s.pending_flushes
                ));
            }
        }
        out
    }
}

impl Default for QshSubHalManager {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for QshSubHalManager {
    fn drop(&mut self) {
        self.inner.stop.store(true, Ordering::Release);
        self.inner.wake_fd.signal();
        if let Some(handle) = self
            .worker
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            let _ = handle.join();
        }
    }
}

fn add_epoll_fd(epfd: i32, fd: i32, tag: u64) {
    let mut ev = EpollEvent {
        events: sys::EPOLLIN | sys::EPOLLERR | sys::EPOLLHUP,
        data: tag,
    };
    // SAFETY: `epfd` and `fd` are valid descriptors.
    unsafe {
        let _ = sys::epoll_ctl(epfd, sys::EPOLL_CTL_ADD, fd, &mut ev);
    }
}

fn del_epoll_fd(epfd: i32, fd: i32) {
    // SAFETY: `epfd` and `fd` are valid descriptors.
    unsafe {
        let _ = sys::epoll_ctl(epfd, sys::EPOLL_CTL_DEL, fd, core::ptr::null_mut());
    }
}

fn activate_entry_locked(
    epfd: i32,
    idx: usize,
    ep: QrtrEndpoint,
    entry: &mut SensorEntry,
) -> Result<(), i32> {
    let mut pb_buf = [0u8; 256];

    // 1. Pair calibration helper socket (`gyro_cal` / `mag_cal` / `accel_cal`) if present.
    if let Some(cal_suid) = entry.cal_suid {
        if let Ok(sock) = QrtrSocket::open(true) {
            let cal_req = ClientRequestMsg {
                suid: cal_suid,
                msg_id: MSGID_STD_ON_CHANGE_CONFIG,
                susp_config: SuspendConfig::apss(entry.cal.current_status == 0),
                request: StdRequest {
                    batching: Some(BatchSpec {
                        batch_period: 0,
                        flush_period: Some(u32::MAX),
                        flush_only: false,
                        max_batch: false,
                    }),
                    payload: &[],
                    is_passive: false,
                },
                resampler_config: None,
                threshold_config: None,
            };
            if let Ok(n) = pb::encode_client_request(&cal_req, &mut pb_buf) {
                let _ = sock.send_sns_req(ep, &pb_buf[..n], false);
            }
            add_epoll_fd(epfd, sock.as_raw_fd(), encode_epoll_tag(idx, EPOLL_KIND_CAL));
            entry.cal_sock = Some(sock);
        }
    }

    // 2. Pair `sensor_temperature` helper socket (`gyro` / `gyro_uncal` ADDITIONAL_INFO).
    if let Some(temp_suid) = entry.temp_suid {
        if let Ok(sock) = QrtrSocket::open(true) {
            let mut rate_buf = [0u8; 16];
            if let Ok(rlen) = pb::encode_std_sensor_config(1.0, &mut rate_buf) {
                let temp_req = ClientRequestMsg {
                    suid: temp_suid,
                    msg_id: MSGID_STD_SENSOR_CONFIG,
                    susp_config: SuspendConfig::apss(false),
                    request: StdRequest {
                        batching: None,
                        payload: &rate_buf[..rlen],
                        is_passive: false,
                    },
                    resampler_config: None,
                    threshold_config: None,
                };
                if let Ok(n) = pb::encode_client_request(&temp_req, &mut pb_buf) {
                    let _ = sock.send_sns_req(ep, &pb_buf[..n], false);
                }
            }
            add_epoll_fd(epfd, sock.as_raw_fd(), encode_epoll_tag(idx, EPOLL_KIND_TEMP));
            entry.temp_sock = Some(sock);
        }
    }

    // 3. Open dedicated main QRTR socket for this sensor (isolates shared SUIDs cleanly!).
    let sock = QrtrSocket::open(true)?;
    let n = entry
        .encode_config_request(&mut pb_buf)
        .map_err(|_| sys::EINVAL)?;
    sock.send_sns_req(ep, &pb_buf[..n], true)?;
    add_epoll_fd(epfd, sock.as_raw_fd(), encode_epoll_tag(idx, EPOLL_KIND_MAIN));
    entry.main_sock = Some(sock);
    Ok(())
}

fn deactivate_entry_locked(epfd: i32, ep: Option<QrtrEndpoint>, entry: &mut SensorEntry) {
    entry.active = false;
    entry.pending_flushes = 0;

    if let Some(sock) = entry.main_sock.take() {
        if let Some(ep) = ep {
            let _ = sock.send_disable_req(ep, entry.suid);
        }
        del_epoll_fd(epfd, sock.as_raw_fd());
    }
    if let Some(sock) = entry.cal_sock.take() {
        if let (Some(ep), Some(suid)) = (ep, entry.cal_suid) {
            let _ = sock.send_disable_req(ep, suid);
        }
        del_epoll_fd(epfd, sock.as_raw_fd());
    }
    if let Some(sock) = entry.temp_sock.take() {
        if let (Some(ep), Some(suid)) = (ep, entry.temp_suid) {
            let _ = sock.send_disable_req(ep, suid);
        }
        del_epoll_fd(epfd, sock.as_raw_fd());
    }
}

fn subhal_epoll_loop(inner: Arc<SubHalInner>) {
    let mut ep_events = [EpollEvent::default(); 32];
    let mut recv_buf = vec![0u8; QRTR_RECV_BUF_SIZE];
    // Preallocated hot-path batch buffer (zero per-indication heap allocation!)
    let mut batch: Vec<QshEventPod> = Vec::with_capacity(128);

    while !inner.stop.load(Ordering::Acquire) {
        // SAFETY: `ep_events` holds 32 writable entries.
        let n = unsafe {
            sys::epoll_wait(
                inner.epoll_fd.as_raw(),
                ep_events.as_mut_ptr(),
                ep_events.len() as i32,
                -1,
            )
        };
        if n < 0 {
            if sys::last_errno() == sys::EINTR {
                continue;
            }
            break;
        }

        for ev in &ep_events[..n as usize] {
            let tag = ev.data;
            if tag == EPOLL_TAG_WAKE {
                inner.wake_fd.drain();
                continue;
            }
            if tag == EPOLL_TAG_CTRL {
                handle_ssr_ctrl(&inner, &mut recv_buf);
                continue;
            }

            let (slot_idx, kind) = decode_epoll_tag(tag);
            process_sensor_socket(&inner, slot_idx, kind, &mut recv_buf, &mut batch);
        }
    }
}

fn handle_ssr_ctrl(inner: &SubHalInner, recv_buf: &mut [u8]) {
    let Some(ctrl_sock) = inner.ctrl_sock.as_ref() else {
        return;
    };
    while let Ok((len, from)) = ctrl_sock.recv_from(recv_buf, true) {
        if from.sq_port != QRTR_PORT_CTRL {
            continue;
        }
        let Some(ctrl) = QrtrCtrlPkt::from_le_bytes(&recv_buf[..len]) else {
            continue;
        };
        if ctrl.service != SNS_CLIENT_SVC_ID {
            continue;
        }

        match ctrl.cmd {
            QRTR_TYPE_DEL_SERVER => {
                crate::qlog_w!("ADSP SSR detected (QRTR_TYPE_DEL_SERVER); suspending streams");
                let mut st = inner.state.lock().unwrap_or_else(|e| e.into_inner());
                st.adsp_ep = None;
                st.ssr_count += 1;
                let epfd = inner.epoll_fd.as_raw();
                for s in &mut st.sensors {
                    // Close old sockets while preserving `s.active` for auto-reconnection.
                    if let Some(sock) = s.main_sock.take() {
                        del_epoll_fd(epfd, sock.as_raw_fd());
                    }
                    if let Some(sock) = s.cal_sock.take() {
                        del_epoll_fd(epfd, sock.as_raw_fd());
                    }
                    if let Some(sock) = s.temp_sock.take() {
                        del_epoll_fd(epfd, sock.as_raw_fd());
                    }
                }
            }
            QRTR_TYPE_NEW_SERVER if ctrl.port != 0 => {
                let new_ep = QrtrEndpoint {
                    node: ctrl.node,
                    port: ctrl.port,
                };
                let mut st = inner.state.lock().unwrap_or_else(|e| e.into_inner());
                let was_down = st.adsp_ep.is_none();
                st.adsp_ep = Some(new_ep);
                if was_down {
                    crate::qlog_i!(
                        "ADSP recovered at node={} port={}; restoring active streams",
                        new_ep.node,
                        new_ep.port
                    );
                    inner.time_sync.sync_now();
                    let epfd = inner.epoll_fd.as_raw();
                    for (idx, s) in st.sensors.iter_mut().enumerate() {
                        if s.active && s.main_sock.is_none() {
                            if s.profile == DecodeProfile::StepCounter {
                                s.step_state.on_activate();
                            }
                            let _ = activate_entry_locked(epfd, idx, new_ep, s);
                        }
                    }
                }
            }
            _ => {}
        }
    }
}

fn process_sensor_socket(
    inner: &SubHalInner,
    slot_idx: usize,
    kind: u64,
    recv_buf: &mut [u8],
    batch: &mut Vec<QshEventPod>,
) {
    loop {
        batch.clear();
        let (post_cb, post_ctx, is_wakeup, had_packet) = {
            let mut st = inner.state.lock().unwrap_or_else(|e| e.into_inner());
            let ep = st.adsp_ep;
            let post_cb = st.post_cb;
            let post_ctx = st.post_ctx;
            let Some(entry) = st.sensors.get_mut(slot_idx) else {
                return;
            };
            let sock_ref = match kind {
                EPOLL_KIND_MAIN => entry.main_sock.as_ref(),
                EPOLL_KIND_CAL => entry.cal_sock.as_ref(),
                EPOLL_KIND_TEMP => entry.temp_sock.as_ref(),
                _ => None,
            };
            let Some(sock) = sock_ref else {
                return;
            };
            let (len, from) = match sock.recv_from(recv_buf, true) {
                Ok(v) => v,
                Err(_) => return,
            };
            if from.sq_port == QRTR_PORT_CTRL {
                continue;
            }
            let Some(ind) = qmi_sns::decode_sns_client_ind(&recv_buf[..len]) else {
                continue;
            };

            let is_wakeup = entry.is_wakeup;
            let mut auto_deactivate = false;

            let _ = pb::visit_client_event_msg(ind.pb_payload, |_suid, ce| {
                match kind {
                    EPOLL_KIND_MAIN => {
                        let ts = if ce.msg_id == MSGID_STD_FLUSH_EVENT {
                            0
                        } else {
                            inner.time_sync.adsp_ticks_to_boottime_ns(ce.timestamp)
                        };
                        if entry.decode_event(ce, ts, batch) {
                            auto_deactivate = true;
                        }
                    }
                    EPOLL_KIND_CAL if ce.msg_id == MSGID_CAL_EVENT => {
                        if let Ok(cal) = pb::decode_cal_event(ce.payload) {
                            entry.cal.push(CalSample {
                                qtimer_ts: ce.timestamp,
                                bias: cal.bias,
                                status: cal.status,
                            });
                        }
                    }
                    EPOLL_KIND_TEMP if ce.msg_id == MSGID_STD_SENSOR_EVENT => {
                        if let Ok(se) = pb::decode_std_sensor_event(ce.payload) {
                            if se.data_len > 0 {
                                let ts = inner.time_sync.adsp_ticks_to_boottime_ns(ce.timestamp);
                                entry.emit_temperature_additional_info(se.data[0], ts, batch);
                            }
                        }
                    }
                    _ => {}
                }
            });

            if auto_deactivate {
                deactivate_entry_locked(inner.epoll_fd.as_raw(), ep, entry);
            }

            (post_cb, post_ctx, is_wakeup, true)
        };

        if !had_packet {
            break;
        }
        if !batch.is_empty() {
            if let Some(cb) = post_cb {
                // Invoke C++ `IHalProxyCallback::postEvents` WITHOUT holding mutex!
                // SAFETY: `cb` and `post_ctx` are owned by the static `ISensorsSubHal`.
                unsafe {
                    cb(
                        post_ctx as *mut c_void,
                        batch.as_ptr(),
                        batch.len(),
                        is_wakeup as u8,
                    )
                };
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pb::PbWriter;

    fn make_onyx_47_discovered() -> Vec<DiscoveredAdspSensor> {
        let mut out = Vec::new();
        let streaming_types: &[(&str, bool, &[f32])] = &[
            ("accel", true, &[1.0, 50.0, 200.0, 479.85]),
            ("mag", true, &[1.0, 50.0, 100.0]),
            ("ori", false, &[1.0, 200.0]),
            ("gyro", true, &[1.0, 200.0, 479.85]),
            ("gravity", false, &[5.0, 200.0]),
            ("akm_rotv", false, &[4.76, 200.0]),
            ("game_rv", false, &[5.0, 200.0]),
            ("geomag_rv", false, &[5.0, 100.0]),
            ("ambient_light_cal_strm", false, &[1.0, 50.0]),
            ("sar_sensor", false, &[1.0, 50.0]),
            ("ambient_light_back_strm", false, &[2.0, 15.0]),
            ("ois_manager", false, &[1000.0, 1658.37]),
            ("healthy_use_of_mobile", false, &[0.07, 0.33]),
        ];

        // Exact 47 datatypes from onyx `/mnt/vendor/persist/sensors/sensors_list.txt`
        let onyx_47: &[&str] = &[
            "accel",
            "mag",
            "ori",
            "gyro",
            "ambient_light",
            "gravity",
            "akm_rotv",
            "game_rv",
            "sig_motion",
            "oem_step_detector",
            "oem_step_counter",
            "geomag_rv",
            "tilt",
            "device_orient",
            "persist_stationary_detect",
            "persist_motion_detect",
            "ambient_light_cal_strm",
            "sar_sensor",
            "NonUi",
            "sar_algo",
            "Aod",
            "fod_detector",
            "elevator",
            "pickup",
            "screen_down",
            "knuckle",
            "oem_treadmill",
            "dbtap",
            "ambient_light_back",
            "flicker",
            "har",
            "ambient_light_back_strm",
            "activity_recognition",
            "ois_manager",
            "traffic_detect",
            "eqm",
            "ambient_light_raw",
            "oem_collision_detection",
            "gpd",
            "oem_offbody_detect",
            "basement_detect",
            "holder",
            "healthy_use_of_mobile",
            // 4 internal / helper datatypes
            "gyro_cal",
            "mag_cal",
            "sensor_temperature",
            "pedometer",
        ];
        assert_eq!(onyx_47.len(), 47);

        for (i, &dt) in onyx_47.iter().enumerate() {
            let mut attrs = ParsedAttributes {
                name: dt.to_owned(),
                vendor: "Qualcomm".to_owned(),
                data_type: dt.to_owned(),
                available: true,
                version: 1,
                stream_type: STREAM_TYPE_ON_CHANGE,
                selected_range: Some((0.0, 100.0)),
                selected_resolution: Some(0.01),
                active_current_ua: vec![150],
                ..Default::default()
            };
            if let Some(&(_, is_phys, rates)) = streaming_types.iter().find(|&&(t, _, _)| t == dt) {
                attrs.stream_type = STREAM_TYPE_STREAMING;
                attrs.physical_sensor = is_phys;
                attrs.rates = rates.to_vec();
            }
            out.push(DiscoveredAdspSensor {
                data_type: dt.to_owned(),
                suid: SensorUid::new(0x1000 + i as u64, 0x2000 + i as u64),
                attrs,
            });
        }
        out
    }

    #[test]
    fn test_onyx_47_datatypes_produce_exact_69_sensors_and_handles() {
        let discovered = make_onyx_47_discovered();
        let catalog = build_catalog_from_discovered(&discovered);

        // Exact 69 sensors (68 active + 1 pickup Non-wakeup dropped by HalProxy)!
        assert_eq!(catalog.len(), 69);

        let expected_handles: &[(i32, i32, &str)] = &[
            (0x000b, 1, "android.sensor.accelerometer"),
            (0x0015, 2, "android.sensor.magnetic_field"),
            (0x001f, 3, "android.sensor.orientation"),
            (0x0029, 4, "android.sensor.gyroscope"),
            (0x0033, 5, "android.sensor.light"),
            (0x0034, 5, "android.sensor.light"),
            (0x005b, 9, "android.sensor.gravity"),
            (0x0065, 10, "android.sensor.linear_acceleration"),
            (0x006f, 11, "android.sensor.rotation_vector"),
            (0x008d, 14, "android.sensor.magnetic_field_uncalibrated"),
            (0x0097, 15, "android.sensor.game_rotation_vector"),
            (0x00a1, 16, "android.sensor.gyroscope_uncalibrated"),
            (0x00ac, 17, "android.sensor.significant_motion"),
            (0x00b5, 18, "android.sensor.step_detector"),
            (0x00b6, 18, "android.sensor.step_detector"),
            (0x00bf, 19, "android.sensor.step_counter"),
            (0x00c0, 19, "android.sensor.step_counter"),
            (0x00c9, 20, "android.sensor.geomagnetic_rotation_vector"),
            (0x00de, 22, "android.sensor.tilt_detector"),
            (0x010f, 27, "android.sensor.device_orientation"),
            (0x0110, 27, "android.sensor.device_orientation"),
            (0x0123, 29, "android.sensor.stationary_detect"),
            (0x0124, 29, "android.sensor.stationary_detect"),
            (0x012d, 30, "android.sensor.motion_detect"),
            (0x012e, 30, "android.sensor.motion_detect"),
            (0x015f, 35, "android.sensor.accelerometer_uncalibrated"),
            (0x042f, 33_171_007, "xiaomi.sensor.ambientlight.factory"),
            (0x047f, 33_171_015, "xiaomi.sensor.sar"),
            (0x04f7, 33_171_027, "xiaomi.sensor.nonui"),
            (0x04f8, 33_171_027, "xiaomi.sensor.nonui"),
            (0x0502, 33_171_028, "xiaomi.sensor.sar_algo"),
            (0x050c, 33_171_029, "xiaomi.sensor.aod"),
            (0x0516, 33_171_030, "xiaomi.sensor.fod_detector"),
            (0x053e, 33_171_034, "xiaomi.sensor.elevator"),
            (0x0551, 33_171_036, "xiaomi.sensor.pickup"),
            (0x0552, 33_171_036, "xiaomi.sensor.pickup"),
            (0x055b, 33_171_037, "xiaomi.sensor.screen_down"),
            (0x055c, 33_171_037, "xiaomi.sensor.screen_down"),
            (0x0565, 33_171_038, "xiaomi.sensor.knuckle"),
            (0x0566, 33_171_038, "xiaomi.sensor.knuckle"),
            (0x0583, 33_171_041, "xiaomi.sensor.treadmill"),
            (0x0584, 33_171_041, "xiaomi.sensor.treadmill"),
            (0x05ab, 33_171_045, "xiaomi.sensor.dbtap"),
            (0x05ac, 33_171_045, "xiaomi.sensor.dbtap"),
            (0x060f, 33_171_055, "xiaomi.sensor.back_lux"),
            (0x0610, 33_171_055, "xiaomi.sensor.back_lux"),
            (0x0619, 33_171_056, "xiaomi.sensor.flicker"),
            (0x061a, 33_171_056, "xiaomi.sensor.flicker"),
            (0x06a5, 33_171_070, "xiaomi.sensor.har"),
            (0x06a6, 33_171_070, "xiaomi.sensor.har"),
            (0x073b, 33_171_085, "xiaomi.sensor.back_lux_strm"),
            (0x076d, 33_171_090, "xiaomi.sensor.activity_recognition"),
            (0x076e, 33_171_090, "xiaomi.sensor.activity_recognition"),
            (0x079f, 33_171_095, "xiaomi.sensor.oem_pocket"),
            (0x07a9, 33_171_096, "xiaomi.sensor.ois_sensor"),
            (0x07b3, 33_171_097, "xiaomi.sensor.traffic_detect"),
            (0x07b4, 33_171_097, "xiaomi.sensor.traffic_detect"),
            (0x07d1, 33_171_100, "xiaomi.sensor.eqm"),
            (0x07d2, 33_171_100, "xiaomi.sensor.eqm"),
            (0x083f, 33_171_111, "xiaomi.sensor.ambientlight.raw"),
            (0x0867, 33_171_115, "xiaomi.sensor.oem_collision_detection"),
            (0x0868, 33_171_115, "xiaomi.sensor.oem_collision_detection"),
            (0x0899, 33_171_120, "xiaomi.sensor.gpd"),
            (0x08a4, 33_171_121, "xiaomi.sensor.oem_offbody_detect"),
            (0x08ad, 33_171_122, "xiaomi.sensor.basement_detect"),
            (0x08ae, 33_171_122, "xiaomi.sensor.basement_detect"),
            (0x08cb, 33_171_125, "xiaomi.sensor.oem_holder"),
            (0x08cc, 33_171_125, "xiaomi.sensor.oem_holder"),
            (0x08e9, 33_171_128, "xiaomi.sensor.healthy_use_of_mobile"),
        ];
        assert_eq!(expected_handles.len(), 69);

        for (entry, &(exp_h, exp_t, exp_str)) in catalog.iter().zip(expected_handles.iter()) {
            assert_eq!(entry.info.handle, exp_h, "handle mismatch for {exp_str}");
            assert_eq!(entry.info.sensor_type, exp_t, "type mismatch for {exp_str}");
            let len = simd::find_first_nul(&entry.info.type_as_string);
            assert_eq!(
                core::str::from_utf8(&entry.info.type_as_string[..len]).unwrap(),
                exp_str
            );
            // Zero direct channel bits (Phase 1 cleanly disabled)
            assert_eq!(entry.info.flags & DIRECT_CHANNEL_FLAGS_MASK, 0);
            // Zero wakeup continuous sensors
            assert!(!is_excluded_wakeup_continuous(entry.info.flags));
        }

        // Verify pickup Wakeup has clean flags = 0x5 (ONE_SHOT | WAKE_UP) & minDelay = -1
        let pickup_w = catalog.iter().find(|s| s.info.handle == 0x0552).unwrap();
        assert_eq!(pickup_w.info.flags, 0x5);
        assert_eq!(pickup_w.info.min_delay, -1);

        // Verify gyro & gyro_uncal carry ADDITIONAL_INFO (0x40) and pair gyro_cal + sensor_temperature
        let gyro = catalog.iter().find(|s| s.info.handle == 0x0029).unwrap();
        assert_ne!(gyro.info.flags & SENSOR_FLAG_ADDITIONAL_INFO, 0);
        assert!(gyro.cal_suid.is_some());
        assert!(gyro.temp_suid.is_some());
        let gyro_uncal = catalog.iter().find(|s| s.info.handle == 0x00a1).unwrap();
        assert_ne!(gyro_uncal.info.flags & SENSOR_FLAG_ADDITIONAL_INFO, 0);
        assert!(gyro_uncal.temp_suid.is_some());

        // Verify shared SUIDs: gravity + linear_acceleration, NonUi + oem_pocket
        let grav = catalog.iter().find(|s| s.info.handle == 0x005b).unwrap();
        let lin = catalog.iter().find(|s| s.info.handle == 0x0065).unwrap();
        assert_eq!(grav.suid, lin.suid);
        let nonui = catalog.iter().find(|s| s.info.handle == 0x04f7).unwrap();
        let pocket = catalog.iter().find(|s| s.info.handle == 0x079f).unwrap();
        assert_eq!(nonui.suid, pocket.suid);
    }

    #[test]
    fn test_all_critical_sensor_decode_quirks() {
        let discovered = make_onyx_47_discovered();
        let mut catalog = build_catalog_from_discovered(&discovered);

        // 1. ambient_light STRICT filter (status == 3 && len >= 2) vs ambient_light_raw NO filter
        let mut pb_als_bad_status = [0u8; 32];
        let mut w = PbWriter::new(&mut pb_als_bad_status);
        w.write_f32(1, 250.0).unwrap();
        w.write_f32(1, 1024.0).unwrap();
        w.write_varint(2, 2).unwrap(); // ACCURACY_MEDIUM -> MUST be dropped by ambient_light
        let n_bad = w.len();

        let mut pb_als_good = [0u8; 32];
        let mut wg = PbWriter::new(&mut pb_als_good);
        wg.write_f32(1, 250.0).unwrap();
        wg.write_f32(1, 1024.0).unwrap();
        wg.write_f32(1, 1.0).unwrap();
        wg.write_varint(2, 3).unwrap(); // ACCURACY_HIGH
        let n_good = wg.len();

        let mut out = Vec::new();
        let als = catalog.iter_mut().find(|s| s.info.handle == 0x0033).unwrap();
        als.decode_event(
            ClientEvent {
                msg_id: MSGID_STD_SENSOR_EVENT,
                timestamp: 100,
                payload: &pb_als_bad_status[..n_bad],
            },
            1000,
            &mut out,
        );
        assert!(out.is_empty(), "ambient_light must drop status != 3");

        als.decode_event(
            ClientEvent {
                msg_id: MSGID_STD_SENSOR_EVENT,
                timestamp: 200,
                payload: &pb_als_good[..n_good],
            },
            2000,
            &mut out,
        );
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].data[0], 250.0);
        assert_eq!(out[0].data[1], 1024.0);
        assert_eq!(out[0].data[2], 1.0);

        // Duplicate ON_CHANGE payload with higher timestamp MUST be deduplicated!
        als.decode_event(
            ClientEvent {
                msg_id: MSGID_STD_SENSOR_EVENT,
                timestamp: 300,
                payload: &pb_als_good[..n_good],
            },
            3000,
            &mut out,
        );
        assert_eq!(out.len(), 1, "identical ON_CHANGE payload must be dropped");

        // ambient_light_raw MUST accept status == 2 (unfiltered for yasvara-alsd!)
        out.clear();
        let als_raw = catalog.iter_mut().find(|s| s.info.handle == 0x083f).unwrap();
        als_raw.decode_event(
            ClientEvent {
                msg_id: MSGID_STD_SENSOR_EVENT,
                timestamp: 100,
                payload: &pb_als_bad_status[..n_bad],
            },
            1000,
            &mut out,
        );
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].data[0], 250.0);

        // 2. oem_pocket `0.0 -> 5.0` remap on msg_id 0x376
        out.clear();
        let mut pb_pocket = [0u8; 32];
        let mut wp = PbWriter::new(&mut pb_pocket);
        wp.write_f32(1, 0.0).unwrap();
        wp.write_f32(1, 1.0).unwrap();
        wp.write_varint(2, 3).unwrap();
        let n_p = wp.len();
        let pocket = catalog.iter_mut().find(|s| s.info.handle == 0x079f).unwrap();
        pocket.decode_event(
            ClientEvent {
                msg_id: MSGID_OEM_POCKET_EVENT,
                timestamp: 100,
                payload: &pb_pocket[..n_p],
            },
            1000,
            &mut out,
        );
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].data[0], 5.0, "oem_pocket must remap 0.0 -> 5.0");

        // 3. akm_rotv appends data[4] = -1.0 and clamps sample_period_ns <= 200ms
        out.clear();
        let rotv = catalog.iter_mut().find(|s| s.info.handle == 0x006f).unwrap();
        assert_eq!(rotv.compute_clamped_period_ns(500_000_000), 200_000_000);
        let mut pb_rv = [0u8; 32];
        let mut wr = PbWriter::new(&mut pb_rv);
        wr.write_f32(1, 0.1).unwrap();
        wr.write_f32(1, 0.2).unwrap();
        wr.write_f32(1, 0.3).unwrap();
        wr.write_f32(1, 0.9).unwrap();
        wr.write_varint(2, 3).unwrap();
        let n_rv = wr.len();
        rotv.decode_event(
            ClientEvent {
                msg_id: MSGID_STD_SENSOR_EVENT,
                timestamp: 100,
                payload: &pb_rv[..n_rv],
            },
            1000,
            &mut out,
        );
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].data_len, 5);
        assert_eq!(out[0].data[4], -1.0);

        // 4. gyro calibration bias subtraction + temperature ADDITIONAL_INFO 3-event frame
        out.clear();
        let gyro = catalog.iter_mut().find(|s| s.info.handle == 0x0029).unwrap();
        gyro.cal.push(CalSample {
            qtimer_ts: 90,
            bias: [0.05, -0.05, 0.10],
            status: 3,
        });
        let mut pb_gyro = [0u8; 32];
        let mut wgy = PbWriter::new(&mut pb_gyro);
        wgy.write_f32(1, 1.05).unwrap();
        wgy.write_f32(1, 2.05).unwrap();
        wgy.write_f32(1, 3.10).unwrap();
        wgy.write_varint(2, 3).unwrap();
        let n_gy = wgy.len();
        gyro.decode_event(
            ClientEvent {
                msg_id: MSGID_STD_SENSOR_EVENT,
                timestamp: 100,
                payload: &pb_gyro[..n_gy],
            },
            1000,
            &mut out,
        );
        assert_eq!(out.len(), 1);
        assert!((out[0].data[0] - 1.0).abs() < 1e-5);
        assert!((out[0].data[1] - 2.1).abs() < 1e-5);
        assert!((out[0].data[2] - 3.0).abs() < 1e-5);

        out.clear();
        gyro.emit_temperature_additional_info(36.5, 2000, &mut out);
        assert_eq!(out.len(), 3);
        assert_eq!(out[0].aux_u32, AINFO_BEGIN);
        assert_eq!(out[1].aux_u32, AINFO_INTERNAL_TEMPERATURE);
        assert_eq!(out[1].data[0], 36.5);
        assert_eq!(out[2].aux_u32, AINFO_END);

        // 5. step_counter persistence across deactivate & SSR reset
        let mut sc = StepCounterState::default();
        sc.on_activate();
        assert_eq!(sc.update(100), 0); // initial rebase
        assert_eq!(sc.update(125), 25);
        sc.on_activate(); // deactivate + reactivate
        assert_eq!(sc.update(140), 25);
        assert_eq!(sc.update(150), 35);
        // SSR resets ADSP counter to 5 -> must remain monotonic (35 + 5 = 40)
        assert_eq!(sc.update(5), 40);

        // 6. gravity (data[0..3]) + linear_acceleration (data[3..6]) from shared SUID
        out.clear();
        let mut pb_grav6 = [0u8; 48];
        let mut wg6 = PbWriter::new(&mut pb_grav6);
        for v in [0.1f32, 0.2, 9.8, -0.5, 0.6, 0.7] {
            wg6.write_f32(1, v).unwrap();
        }
        wg6.write_varint(2, 3).unwrap();
        let n_g6 = wg6.len();
        let grav = catalog.iter_mut().find(|s| s.info.handle == 0x005b).unwrap();
        grav.decode_event(
            ClientEvent {
                msg_id: MSGID_STD_SENSOR_EVENT,
                timestamp: 100,
                payload: &pb_grav6[..n_g6],
            },
            1000,
            &mut out,
        );
        assert_eq!(&out[0].data[..3], &[0.1, 0.2, 9.8]);

        out.clear();
        let lin = catalog.iter_mut().find(|s| s.info.handle == 0x0065).unwrap();
        lin.decode_event(
            ClientEvent {
                msg_id: MSGID_STD_SENSOR_EVENT,
                timestamp: 100,
                payload: &pb_grav6[..n_g6],
            },
            1000,
            &mut out,
        );
        assert_eq!(&out[0].data[..3], &[-0.5, 0.6, 0.7]);

        // 7. pickup Wakeup (0x0552) auto-deactivates on OEM1 event
        out.clear();
        let mut pb_oem1 = [0u8; 16];
        let mut wo1 = PbWriter::new(&mut pb_oem1);
        wo1.write_f32(1, 1.0).unwrap();
        wo1.write_varint(2, 3).unwrap();
        let n_o1 = wo1.len();
        let pickup = catalog.iter_mut().find(|s| s.info.handle == 0x0552).unwrap();
        let auto_off = pickup.decode_event(
            ClientEvent {
                msg_id: MSGID_OEM1_DATA,
                timestamp: 100,
                payload: &pb_oem1[..n_o1],
            },
            1000,
            &mut out,
        );
        assert!(auto_off, "pickup Wakeup one-shot must auto-deactivate");
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].data[0], 1.0);

        // 8. NonUi forces batch_period=0 while ambient_light converts sample_period_ns -> batch_period_us
        let mut req_buf = [0u8; 256];
        let nonui = catalog.iter_mut().find(|s| s.info.handle == 0x04f7).unwrap();
        nonui.sample_period_ns = 500_000_000;
        nonui.max_report_latency_ns = 100_000_000;
        let rn = nonui.encode_config_request(&mut req_buf).unwrap();
        assert!(rn > 20);
        // Verify batching submsg is omitted (batch_period forced to 0, flush_period None)
        // vs ambient_light which encodes batch_period = 500_000 us
        let als2 = catalog.iter_mut().find(|s| s.info.handle == 0x0033).unwrap();
        als2.sample_period_ns = 500_000_000;
        als2.max_report_latency_ns = 0;
        let ra = als2.encode_config_request(&mut req_buf).unwrap();
        assert!(ra > rn, "ambient_light config should include converted batch_period");
    }
}
