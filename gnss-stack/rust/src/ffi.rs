// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Pure `extern "C"` ABI boundary (`yasvara_gnss_*`) consumed by the thin C++ AIDL V4 shim.
//!
//! Zero business logic lives here. Every entrypoint validates null pointers and lengths
//! before forming Rust slices, documents `# Safety`, and annotates every `unsafe` block.

use core::ffi::{c_char, CStr};
use core::mem::{align_of, size_of};

use crate::qmi_loc::ProtocolConfigParams;
use crate::qrtr_client::{boottime_ns, realtime_ms, GnssCallbacksC, GnssEngine, WorkerCommand};
use crate::state::{
    BlocklistedSourcePod, GnssCapabilitiesPod, GnssDataPod, GnssDebugSnapshotPod, GnssLocationPod,
    GnssMeasurementPod, GnssPositionModePod, GnssPowerStatsPod, GnssSvInfoPod, GnssSvListPod,
    GPS_CONF_PATH, MAX_BLOCKLIST_ENTRIES,
};

pub const GNSS_ABI_LAYOUT_COUNT: usize = 20;

/// Writes exact `sizeof` and `alignof` for all 10 FFI POD structs into `out[0..20]`
/// so C++ `static_assert` and host tests enforce bit-exact ABI parity.
///
/// # Safety
/// `out` must be non-null and writable for at least `GNSS_ABI_LAYOUT_COUNT` (`20`) `usize` elements.
#[no_mangle]
pub unsafe extern "C" fn yasvara_gnss_abi_sizes(out: *mut usize, count: usize) -> i32 {
    if out.is_null() || count < GNSS_ABI_LAYOUT_COUNT {
        return -1;
    }
    let vals: [usize; GNSS_ABI_LAYOUT_COUNT] = [
        size_of::<GnssLocationPod>(),
        align_of::<GnssLocationPod>(),
        size_of::<GnssSvInfoPod>(),
        align_of::<GnssSvInfoPod>(),
        size_of::<GnssSvListPod>(),
        align_of::<GnssSvListPod>(),
        size_of::<GnssCapabilitiesPod>(),
        align_of::<GnssCapabilitiesPod>(),
        size_of::<GnssPowerStatsPod>(),
        align_of::<GnssPowerStatsPod>(),
        size_of::<GnssMeasurementPod>(),
        align_of::<GnssMeasurementPod>(),
        size_of::<GnssDataPod>(),
        align_of::<GnssDataPod>(),
        size_of::<GnssDebugSnapshotPod>(),
        align_of::<GnssDebugSnapshotPod>(),
        size_of::<GnssPositionModePod>(),
        align_of::<GnssPositionModePod>(),
        size_of::<BlocklistedSourcePod>(),
        align_of::<BlocklistedSourcePod>(),
    ];
    // SAFETY: per this function's contract.
    let dst = unsafe { core::slice::from_raw_parts_mut(out, GNSS_ABI_LAYOUT_COUNT) };
    dst.copy_from_slice(&vals);
    0
}

/// Allocates and starts the Yasvara GNSS Rust core + non-blocking QRTR epoll worker.
///
/// # Safety
/// `gps_conf_path` may be null (uses `/vendor/etc/gps.conf`) or a valid NUL-terminated UTF-8 C string.
#[no_mangle]
pub unsafe extern "C" fn yasvara_gnss_create(gps_conf_path: *const c_char) -> *mut GnssEngine {
    let path = if gps_conf_path.is_null() {
        GPS_CONF_PATH
    } else {
        // SAFETY: per this function's contract.
        unsafe { CStr::from_ptr(gps_conf_path) }
            .to_str()
            .unwrap_or(GPS_CONF_PATH)
    };
    match GnssEngine::new(path, true) {
        Some(engine) => Box::into_raw(Box::new(engine)),
        None => core::ptr::null_mut(),
    }
}

/// Shuts down the QRTR worker thread and frees the `GnssEngine`.
///
/// # Safety
/// `engine` must be null or a pointer previously returned by `yasvara_gnss_create` and not yet freed.
#[no_mangle]
pub unsafe extern "C" fn yasvara_gnss_destroy(engine: *mut GnssEngine) {
    if engine.is_null() {
        return;
    }
    // SAFETY: per this function's contract.
    drop(unsafe { Box::from_raw(engine) });
}

/// Registers C++ AIDL callback dispatchers.
///
/// # Safety
/// `engine` and `cbs` must be non-null valid pointers.
#[no_mangle]
pub unsafe extern "C" fn yasvara_gnss_set_callbacks(
    engine: *mut GnssEngine,
    cbs: *const GnssCallbacksC,
) -> i32 {
    if engine.is_null() || cbs.is_null() {
        return -1;
    }
    // SAFETY: per this function's contract.
    let eng = unsafe { &*engine };
    // SAFETY: per this function's contract.
    eng.set_callbacks(unsafe { *cbs });
    0
}

/// Retrieves GNSS HAL capabilities and hardware year POD.
///
/// # Safety
/// `engine` and `out` must be non-null valid pointers.
#[no_mangle]
pub unsafe extern "C" fn yasvara_gnss_get_capabilities(
    engine: *const GnssEngine,
    out: *mut GnssCapabilitiesPod,
) -> i32 {
    if engine.is_null() || out.is_null() {
        return -1;
    }
    // SAFETY: per this function's contract.
    let eng = unsafe { &*engine };
    let caps = eng.state_lock().capabilities_pod();
    // SAFETY: per this function's contract.
    unsafe { *out = caps };
    0
}

/// Starts a GNSS tracking session.
///
/// # Safety
/// `engine` must be a valid pointer returned by `yasvara_gnss_create`.
#[no_mangle]
pub unsafe extern "C" fn yasvara_gnss_start(engine: *mut GnssEngine) -> i32 {
    if engine.is_null() {
        return -1;
    }
    // SAFETY: per this function's contract.
    unsafe { &*engine }.enqueue(WorkerCommand::Start);
    0
}

/// Stops the active GNSS tracking session.
///
/// # Safety
/// `engine` must be a valid pointer returned by `yasvara_gnss_create`.
#[no_mangle]
pub unsafe extern "C" fn yasvara_gnss_stop(engine: *mut GnssEngine) -> i32 {
    if engine.is_null() {
        return -1;
    }
    // SAFETY: per this function's contract.
    unsafe { &*engine }.enqueue(WorkerCommand::Stop);
    0
}

/// Updates GNSS position mode options.
///
/// # Safety
/// `engine` and `mode` must be non-null valid pointers.
#[no_mangle]
pub unsafe extern "C" fn yasvara_gnss_set_position_mode(
    engine: *mut GnssEngine,
    mode: *const GnssPositionModePod,
) -> i32 {
    if engine.is_null() || mode.is_null() {
        return -1;
    }
    // SAFETY: per this function's contract.
    let pm = unsafe { *mode };
    // SAFETY: per this function's contract.
    unsafe { &*engine }.enqueue(WorkerCommand::SetPositionMode(pm));
    0
}

/// Enables or disables SV status reporting.
///
/// # Safety
/// `engine` must be a valid pointer returned by `yasvara_gnss_create`.
#[no_mangle]
pub unsafe extern "C" fn yasvara_gnss_set_sv_status(engine: *mut GnssEngine, enable: u8) -> i32 {
    if engine.is_null() {
        return -1;
    }
    // SAFETY: per this function's contract.
    unsafe { &*engine }.enqueue(if enable != 0 {
        WorkerCommand::StartSvStatus
    } else {
        WorkerCommand::StopSvStatus
    });
    0
}

/// Enables or disables NMEA reporting.
///
/// # Safety
/// `engine` must be a valid pointer returned by `yasvara_gnss_create`.
#[no_mangle]
pub unsafe extern "C" fn yasvara_gnss_set_nmea(engine: *mut GnssEngine, enable: u8) -> i32 {
    if engine.is_null() {
        return -1;
    }
    // SAFETY: per this function's contract.
    unsafe { &*engine }.enqueue(if enable != 0 {
        WorkerCommand::StartNmea
    } else {
        WorkerCommand::StopNmea
    });
    0
}

/// Injects UTC reference time into the modem QMI LOC service.
///
/// # Safety
/// `engine` must be a valid pointer returned by `yasvara_gnss_create`.
#[no_mangle]
pub unsafe extern "C" fn yasvara_gnss_inject_time(
    engine: *mut GnssEngine,
    time_ms: i64,
    uncertainty_ms: i32,
) -> i32 {
    if engine.is_null() || time_ms <= 0 {
        return -1;
    }
    // SAFETY: per this function's contract.
    unsafe { &*engine }.enqueue(WorkerCommand::InjectTime {
        time_ms,
        uncertainty_ms,
    });
    0
}

/// Injects a coarse or fused location into the modem QMI LOC service.
///
/// # Safety
/// `engine` and `loc` must be non-null valid pointers.
#[no_mangle]
pub unsafe extern "C" fn yasvara_gnss_inject_location(
    engine: *mut GnssEngine,
    loc: *const GnssLocationPod,
) -> i32 {
    if engine.is_null() || loc.is_null() {
        return -1;
    }
    // SAFETY: per this function's contract.
    let pod = unsafe { *loc };
    // SAFETY: per this function's contract.
    unsafe { &*engine }.enqueue(WorkerCommand::InjectLocation(pod));
    0
}

/// Deletes modem GNSS aiding data per Android `GnssAidingData` bitmask.
///
/// # Safety
/// `engine` must be a valid pointer returned by `yasvara_gnss_create`.
#[no_mangle]
pub unsafe extern "C" fn yasvara_gnss_delete_aiding_data(
    engine: *mut GnssEngine,
    aiding_flags: u32,
) -> i32 {
    if engine.is_null() {
        return -1;
    }
    // SAFETY: per this function's contract.
    unsafe { &*engine }.enqueue(WorkerCommand::DeleteAidingData(aiding_flags));
    0
}

/// Injects PSDS / XTRA3 predicted orbits payload into QMI LOC (`0x00A7` with `0x0035` fallback).
///
/// # Safety
/// `engine` must be valid; `data` must hold `len` readable bytes (when `len > 0`).
#[no_mangle]
pub unsafe extern "C" fn yasvara_gnss_inject_psds(
    engine: *mut GnssEngine,
    data: *const u8,
    len: usize,
) -> i32 {
    if engine.is_null() || data.is_null() || len == 0 {
        return -1;
    }
    // SAFETY: per this function's contract.
    let bytes = unsafe { core::slice::from_raw_parts(data, len) };
    // SAFETY: per this function's contract.
    unsafe { &*engine }.enqueue(WorkerCommand::InjectPsds(bytes.to_vec()));
    0
}

/// Configures an A-GNSS SUPL / C2K server URL (`host:port`).
///
/// # Safety
/// `engine` and `hostname` must be non-null; `hostname` must be NUL-terminated UTF-8.
#[no_mangle]
pub unsafe extern "C" fn yasvara_gnss_agnss_set_server(
    engine: *mut GnssEngine,
    agnss_type: i32,
    hostname: *const c_char,
    port: i32,
) -> i32 {
    if engine.is_null() || hostname.is_null() || !(1..=65535).contains(&port) {
        return -1;
    }
    // SAFETY: per this function's contract.
    let Ok(host) = unsafe { CStr::from_ptr(hostname) }.to_str() else {
        return -1;
    };
    let url = format!("{host}:{port}");
    // SAFETY: per this function's contract.
    unsafe { &*engine }.enqueue(WorkerCommand::SetServer { agnss_type, url });
    0
}

/// Reports A-GNSS data connection status (`state`: `1=OPEN`, `2=CLOSED`, `3=FAILED`).
///
/// # Safety
/// `engine` must be valid; `apn` may be null or a valid NUL-terminated UTF-8 string.
#[no_mangle]
pub unsafe extern "C" fn yasvara_gnss_agnss_data_conn(
    engine: *mut GnssEngine,
    state: i32,
    network_handle: i64,
    apn: *const c_char,
    apn_ip_type: i32,
) -> i32 {
    if engine.is_null() {
        return -1;
    }
    let apn_str = if apn.is_null() {
        String::new()
    } else {
        // SAFETY: per this function's contract.
        unsafe { CStr::from_ptr(apn) }
            .to_str()
            .unwrap_or("")
            .to_owned()
    };
    let cmd = match state {
        1 => WorkerCommand::DataConnOpen {
            network_handle,
            apn: apn_str,
            apn_ip_type,
        },
        2 => WorkerCommand::DataConnClosed,
        _ => WorkerCommand::DataConnFailed,
    };
    // SAFETY: per this function's contract.
    unsafe { &*engine }.enqueue(cmd);
    0
}

/// Updates GNSS protocol configuration (`key`: `1=supl_ver, 2=supl_mode, 3=lpp, 4=glo_proto, 5=es_ext_sec`).
///
/// # Safety
/// `engine` must be a valid pointer returned by `yasvara_gnss_create`.
#[no_mangle]
pub unsafe extern "C" fn yasvara_gnss_set_protocol_config(
    engine: *mut GnssEngine,
    key: i32,
    value: u32,
) -> i32 {
    if engine.is_null() {
        return -1;
    }
    let mut cfg = ProtocolConfigParams::default();
    match key {
        1 => cfg.supl_version = Some(value),
        2 => cfg.supl_mode = Some(value),
        3 => cfg.lpp_profile = Some(value),
        4 => cfg.glonass_protocol = Some(value),
        5 => cfg.es_extension_sec = Some(value),
        _ => return -1,
    }
    // SAFETY: per this function's contract.
    unsafe { &*engine }.enqueue(WorkerCommand::SetProtocolConfig(cfg));
    0
}

/// Replaces the satellite blocklist and pushes it to QMI LOC.
///
/// # Safety
/// `engine` must be valid; `items` must hold `count` readable `BlocklistedSourcePod`s (or null if `count == 0`).
#[no_mangle]
pub unsafe extern "C" fn yasvara_gnss_set_blocklist(
    engine: *mut GnssEngine,
    items: *const BlocklistedSourcePod,
    count: usize,
) -> i32 {
    if engine.is_null() || (items.is_null() && count != 0) || count > MAX_BLOCKLIST_ENTRIES {
        return -1;
    }
    let list = if count == 0 {
        Vec::new()
    } else {
        // SAFETY: per this function's contract.
        unsafe { core::slice::from_raw_parts(items, count) }.to_vec()
    };
    // SAFETY: per this function's contract.
    unsafe { &*engine }.enqueue(WorkerCommand::SetBlocklist(list));
    0
}

/// Requests GNSS hardware power consumption stats asynchronously.
///
/// # Safety
/// `engine` must be a valid pointer returned by `yasvara_gnss_create`.
#[no_mangle]
pub unsafe extern "C" fn yasvara_gnss_request_power_stats(engine: *mut GnssEngine) -> i32 {
    if engine.is_null() {
        return -1;
    }
    // SAFETY: per this function's contract.
    unsafe { &*engine }.enqueue(WorkerCommand::RequestPowerStats);
    0
}

/// Starts or stops raw GNSS measurement streaming.
///
/// # Safety
/// `engine` must be a valid pointer returned by `yasvara_gnss_create`.
#[no_mangle]
pub unsafe extern "C" fn yasvara_gnss_set_measurement(
    engine: *mut GnssEngine,
    enable: u8,
    full_tracking: u8,
    interval_ms: i32,
) -> i32 {
    if engine.is_null() {
        return -1;
    }
    // SAFETY: per this function's contract.
    unsafe { &*engine }.enqueue(WorkerCommand::SetMeasurement {
        enabled: enable != 0,
        full_tracking: full_tracking != 0,
        interval_ms: interval_ms.max(100),
    });
    0
}

/// Captures a snapshot of debug position, time, and SV count for `IGnssDebug::getDebugData`.
///
/// # Safety
/// `engine` and `out` must be non-null valid pointers.
#[no_mangle]
pub unsafe extern "C" fn yasvara_gnss_get_debug_snapshot(
    engine: *const GnssEngine,
    out: *mut GnssDebugSnapshotPod,
) -> i32 {
    if engine.is_null() || out.is_null() {
        return -1;
    }
    // SAFETY: per this function's contract.
    let eng = unsafe { &*engine };
    let snap = eng
        .state_lock()
        .debug_snapshot(boottime_ns(), realtime_ms());
    // SAFETY: per this function's contract.
    unsafe { *out = snap };
    0
}

/// Updates the NFW proxy app allowlist (`IGnssVisibilityControl::enableNfwLocationAccess`).
///
/// # Safety
/// `engine` must be valid; `apps` must hold `count` valid NUL-terminated UTF-8 pointers (or null when `count == 0`).
#[no_mangle]
pub unsafe extern "C" fn yasvara_gnss_set_nfw_proxy_apps(
    engine: *mut GnssEngine,
    apps: *const *const c_char,
    count: usize,
) -> i32 {
    if engine.is_null() || (apps.is_null() && count != 0) || count > 64 {
        return -1;
    }
    let mut list = Vec::with_capacity(count);
    if count > 0 {
        // SAFETY: per this function's contract.
        let ptrs = unsafe { core::slice::from_raw_parts(apps, count) };
        for &p in ptrs {
            if !p.is_null() {
                // SAFETY: per this function's contract.
                if let Ok(s) = unsafe { CStr::from_ptr(p) }.to_str() {
                    list.push(s.to_owned());
                }
            }
        }
    }
    // SAFETY: per this function's contract.
    let eng = unsafe { &*engine };
    eng.state_lock().nfw_proxy_apps = list;
    0
}
