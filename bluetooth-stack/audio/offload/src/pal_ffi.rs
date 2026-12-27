// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! All 29 `extern "C"` PAL & AudioCoreHAL BT offload bridge symbols exported by `btaudio_offload_if.so`.
//!
//! Verified against CAF PAL `Bluetooth.cpp`, `AudioExtension.cpp`, `StreamOutPrimary.cpp`,
//! `StreamInPrimary.cpp`, and Ghidra headless decompilation of `btaudio_offload_if.so`.

use core::ffi::c_void;
use std::thread;
use std::time::Duration;

use android_hardware_audio_common::aidl::android::hardware::audio::common::{
    PlaybackTrackMetadata::PlaybackTrackMetadata,
    RecordTrackMetadata::RecordTrackMetadata,
    SinkMetadata::SinkMetadata,
    SourceMetadata::SourceMetadata,
};
use android_hardware_bluetooth_audio::aidl::android::hardware::bluetooth::audio::LatencyMode::LatencyMode;
use android_media_audio_common_types::aidl::android::media::audio::common::{
    AudioContentType::AudioContentType,
    AudioSource::AudioSource,
    AudioUsage::AudioUsage,
};
use log::{debug, info, warn};
use yasvara_bt_audio_core::pal_codecs::CODEC_TYPE_INVALID;
use yasvara_bt_audio_core::state::{
    CtrlAck, StreamState, SwPlaybackTrackMeta, SwRecordTrackMeta, session_type,
};

use crate::{ReconfigCallback, ensure_factory_registered, registry};

/// C `source_metadata_t` passed by `StreamOutPrimary.cpp`.
#[repr(C)]
struct CSourceMetadata {
    track_count: usize,
    tracks: *const SwPlaybackTrackMeta,
}

/// C `sink_metadata_t` passed by `StreamInPrimary.cpp`.
#[repr(C)]
struct CSinkMetadata {
    track_count: usize,
    tracks: *const SwRecordTrackMeta,
}

#[no_mangle]
pub extern "C" fn bt_audio_pre_init() {
    let rc = ensure_factory_registered();
    info!("bt_audio_pre_init() -> {rc}");
}

#[no_mangle]
pub extern "C" fn register_reconfig_cb(cb: Option<ReconfigCallback>) {
    registry().set_reconfig_cb(cb);
    info!("register_reconfig_cb(present={})", cb.is_some());
}

#[no_mangle]
pub extern "C" fn unregister_reconfig_cb() {
    registry().set_reconfig_cb(None);
    info!("unregister_reconfig_cb()");
}

#[no_mangle]
pub extern "C" fn audio_stream_open_api(st: u32) -> i32 {
    let reg = registry();
    if reg.wait_for_session_ready(st, Duration::from_millis(1000)) {
        info!("audio_stream_open_api(st={st}) -> 0");
        0
    } else {
        warn!("audio_stream_open_api(st={st}) -> -1 (session not ready)");
        -1
    }
}

#[no_mangle]
pub extern "C" fn audio_stream_open() -> i32 {
    audio_stream_open_api(session_type::A2DP_HW_ENC)
}

#[no_mangle]
pub extern "C" fn audio_stream_close_api(st: u32) -> i32 {
    let reg = registry();
    let Some(slot) = reg.slot(st) else { return 0 };
    let needs_suspend = {
        let inner = slot.ctrl.lock().unwrap();
        matches!(inner.state, StreamState::Started | StreamState::Starting)
    };
    if needs_suspend {
        let _ = reg.request_suspend_stream(st, false);
    }
    reg.on_stream_closed(st);
    info!("audio_stream_close_api(st={st}) -> 1");
    // PAL checks `if (!audio_stream_close_api(st))` as an error; 1 == true (success).
    1
}

#[no_mangle]
pub extern "C" fn audio_stream_close() -> i32 {
    audio_stream_close_api(session_type::A2DP_HW_ENC)
}

#[no_mangle]
pub extern "C" fn audio_start_stream_api(st: u32) -> i32 {
    let reg = registry();
    let mut ack = reg.request_start_stream(st, None);

    // Retry once on transient A2DP failure / incall failure (matches QTI btaudio_offload_if).
    if st == session_type::A2DP_HW_ENC
        && matches!(ack, CtrlAck::Failure | CtrlAck::IncallFailure)
    {
        warn!("audio_start_stream_api(st={st}) got {ack:?}, retrying once after 100ms");
        thread::sleep(Duration::from_millis(100));
        ack = reg.request_start_stream(st, None);
    }

    match ack {
        CtrlAck::Success => {
            info!("audio_start_stream_api(st={st}) -> 0 (SUCCESS)");
            0
        }
        CtrlAck::Reconfiguration => {
            // Return 0 so PAL completes open cleanly while reconfig_cb suspends/resumes.
            info!("audio_start_stream_api(st={st}) -> 0 (RECONFIGURATION)");
            0
        }
        other => {
            warn!("audio_start_stream_api(st={st}) -> {} ({other:?})", other as i32);
            other as i32
        }
    }
}

#[no_mangle]
pub extern "C" fn audio_start_stream() -> i32 {
    audio_start_stream_api(session_type::A2DP_HW_ENC)
}

#[no_mangle]
pub extern "C" fn audio_stream_start() -> i32 {
    audio_start_stream_api(session_type::A2DP_HW_ENC)
}

#[no_mangle]
pub extern "C" fn audio_sink_start_stream() -> i32 {
    audio_start_stream_api(session_type::A2DP_HW_DEC)
}

#[no_mangle]
pub extern "C" fn audio_sink_stream_start() -> i32 {
    audio_start_stream_api(session_type::A2DP_HW_DEC)
}

#[no_mangle]
pub extern "C" fn audio_stop_stream_api(st: u32) -> i32 {
    let ack = registry().request_suspend_stream(st, false);
    if matches!(ack, CtrlAck::Success | CtrlAck::SktDisconnected) {
        info!("audio_stop_stream_api(st={st}) -> 0");
        0
    } else {
        warn!("audio_stop_stream_api(st={st}) -> -1 ({ack:?})");
        -1
    }
}

#[no_mangle]
pub extern "C" fn audio_stop_stream() -> i32 {
    audio_stop_stream_api(session_type::A2DP_HW_ENC)
}

#[no_mangle]
pub extern "C" fn audio_stream_stop() -> i32 {
    audio_stop_stream_api(session_type::A2DP_HW_ENC)
}

#[no_mangle]
pub extern "C" fn audio_sink_stop_stream() -> i32 {
    audio_stop_stream_api(session_type::A2DP_HW_DEC)
}

#[no_mangle]
pub extern "C" fn audio_sink_stream_stop() -> i32 {
    audio_stop_stream_api(session_type::A2DP_HW_DEC)
}

#[no_mangle]
pub extern "C" fn audio_suspend_stream_api(st: u32) -> i32 {
    let ack = registry().request_suspend_stream(st, true);
    if matches!(ack, CtrlAck::Success | CtrlAck::SktDisconnected) {
        info!("audio_suspend_stream_api(st={st}) -> 0");
        0
    } else {
        warn!("audio_suspend_stream_api(st={st}) -> -1 ({ack:?})");
        -1
    }
}

#[no_mangle]
pub extern "C" fn audio_suspend_stream() -> i32 {
    audio_suspend_stream_api(session_type::A2DP_HW_ENC)
}

#[no_mangle]
pub extern "C" fn audio_stream_suspend() -> i32 {
    audio_suspend_stream_api(session_type::A2DP_HW_ENC)
}

#[no_mangle]
pub extern "C" fn audio_sink_suspend_stream() -> i32 {
    audio_suspend_stream_api(session_type::A2DP_HW_DEC)
}

#[no_mangle]
pub extern "C" fn audio_sink_stream_suspend() -> i32 {
    audio_suspend_stream_api(session_type::A2DP_HW_DEC)
}

#[no_mangle]
pub extern "C" fn audio_get_codec_config_api(
    st: u32,
    multicast: *mut u8,
    num_dev: *mut u8,
    codec_format: *mut u32,
) -> *mut c_void {
    if !multicast.is_null() {
        // SAFETY: Caller passes valid out-pointer per PAL ABI.
        unsafe { *multicast = 0 };
    }
    if !num_dev.is_null() {
        unsafe { *num_dev = 1 };
    }
    let Some(slot) = registry().slot(st) else {
        if !codec_format.is_null() {
            unsafe { *codec_format = CODEC_TYPE_INVALID };
        }
        return core::ptr::null_mut();
    };
    let mut inner = slot.ctrl.lock().unwrap();
    let (ptr, fmt) = inner.codec_storage.as_pal_ptr();
    if !codec_format.is_null() {
        unsafe { *codec_format = fmt };
    }
    info!("audio_get_codec_config_api(st={st}) -> fmt=0x{fmt:08X} ptr={ptr:?}");
    ptr
}

#[no_mangle]
pub extern "C" fn audio_get_codec_config(
    multicast: *mut u8,
    num_dev: *mut u8,
    codec_format: *mut u32,
) -> *mut c_void {
    audio_get_codec_config_api(session_type::A2DP_HW_ENC, multicast, num_dev, codec_format)
}

#[no_mangle]
pub extern "C" fn audio_check_a2dp_ready_api(st: u32) -> i32 {
    i32::from(registry().is_session_ready(st))
}

#[no_mangle]
pub extern "C" fn audio_check_a2dp_ready() -> i32 {
    audio_check_a2dp_ready_api(session_type::A2DP_HW_ENC)
}

#[no_mangle]
pub extern "C" fn audio_sink_get_a2dp_latency_api(st: u32) -> u16 {
    const A2DP_INTERNAL_LATENCY_MS: u64 = 101;
    let reg = registry();
    let Some(slot) = reg.slot(st) else { return 99 };
    let (ready, le_delay_us) = {
        let inner = slot.ctrl.lock().unwrap();
        (inner.host_if.is_some() && inner.state != StreamState::Disconnected, inner.le_peer_delay_us)
    };
    if !ready {
        return 99;
    }
    if session_type::is_le_audio(st) && le_delay_us > 0 {
        return ((le_delay_us / 1000).clamp(1, u16::MAX as i32)) as u16;
    }
    // Match stock `btaudio_offload_if.so` (`0x1a074..0x1a09c`): always add 101 ms internal
    // ADSP/BT controller pipeline latency on top of the peer's AVDTP delay report.
    let remote_ms = reg
        .get_presentation_position(st)
        .map(|pos| if pos.remote_delay_ns > 0 { (pos.remote_delay_ns as u64) / 1_000_000 } else { 0 })
        .unwrap_or(0);
    remote_ms.saturating_add(A2DP_INTERNAL_LATENCY_MS).min(u16::MAX as u64) as u16
}

#[no_mangle]
pub extern "C" fn audio_sink_get_a2dp_latency() -> u16 {
    audio_sink_get_a2dp_latency_api(session_type::A2DP_HW_ENC)
}

#[no_mangle]
pub extern "C" fn audio_get_a2dp_sink_latency() -> u16 {
    audio_sink_get_a2dp_latency_api(session_type::A2DP_HW_ENC)
}

fn aidl_to_audio_latency_mode(m: LatencyMode) -> Option<u32> {
    match m {
        LatencyMode::FREE => Some(0),
        LatencyMode::LOW_LATENCY => Some(1),
        LatencyMode::DYNAMIC_SPATIAL_AUDIO_SOFTWARE => Some(2),
        LatencyMode::DYNAMIC_SPATIAL_AUDIO_HARDWARE => Some(3),
        _ => None,
    }
}

fn audio_to_aidl_latency_mode(mode: u32) -> LatencyMode {
    match mode {
        0 => LatencyMode::FREE,
        1 => LatencyMode::LOW_LATENCY,
        2 => LatencyMode::DYNAMIC_SPATIAL_AUDIO_SOFTWARE,
        3 => LatencyMode::DYNAMIC_SPATIAL_AUDIO_HARDWARE,
        _ => LatencyMode::UNKNOWN,
    }
}

#[no_mangle]
pub extern "C" fn audio_stream_get_supported_latency_modes_api(
    st: u32,
    num_modes: *mut usize,
    max_modes: usize,
    modes: *mut u32,
) -> i32 {
    if num_modes.is_null() {
        return -libc::EINVAL;
    }
    let Some(slot) = registry().slot(st) else {
        unsafe { *num_modes = 0 };
        return -libc::EINVAL;
    };
    let inner = slot.ctrl.lock().unwrap();
    let mut written = 0usize;
    for &m in &inner.supported_latency_modes {
        if let Some(val) = aidl_to_audio_latency_mode(m) {
            if written < max_modes && !modes.is_null() {
                unsafe { *modes.add(written) = val };
                written += 1;
            }
        }
    }
    unsafe { *num_modes = written };
    0
}

#[no_mangle]
pub extern "C" fn audio_stream_set_latency_mode_api(st: u32, mode: u32) -> i32 {
    let Some(slot) = registry().slot(st) else { return -libc::EINVAL };
    let host_if = { slot.ctrl.lock().unwrap().host_if.clone() };
    let Some(host) = host_if else { return -libc::ENODEV };
    let aidl_mode = audio_to_aidl_latency_mode(mode);
    match host.setLatencyMode(aidl_mode) {
        Ok(()) => 0,
        Err(e) => {
            warn!("setLatencyMode(st={st}, mode={mode}) failed: {e:?}");
            -libc::EINVAL
        }
    }
}

#[no_mangle]
pub extern "C" fn audio_handoff_triggered() {
    if let Some(slot) = registry().slot(session_type::A2DP_HW_ENC) {
        let mut inner = slot.ctrl.lock().unwrap();
        if inner.state != StreamState::Disconnected {
            inner.state = StreamState::Stopped;
        }
    }
    info!("audio_handoff_triggered()");
}

#[no_mangle]
pub extern "C" fn clear_a2dpsuspend_flag() {
    for st in [
        session_type::A2DP_HW_ENC,
        session_type::LE_AUDIO_HW_ENC,
        session_type::LE_AUDIO_HW_DEC,
        session_type::LE_AUDIO_BROADCAST_HW_ENC,
    ] {
        if let Some(slot) = registry().slot(st) {
            let mut inner = slot.ctrl.lock().unwrap();
            inner.state = inner.state.clear_suspend_flag();
        }
    }
    debug!("clear_a2dpsuspend_flag()");
}

#[no_mangle]
pub extern "C" fn audio_is_scrambling_enabled() -> bool {
    rustutils::android::system_properties::read_bool(
        "persist.vendor.qcom.bluetooth.scram.enabled",
        false,
    )
    .unwrap_or(false)
}

#[no_mangle]
pub extern "C" fn isTwsMonomodeEnable() -> bool {
    false
}

#[no_mangle]
pub extern "C" fn update_metadata(st: u32, metadata: *const c_void) {
    if metadata.is_null() {
        return;
    }
    let Some(slot) = registry().slot(st) else { return };
    let host_if = { slot.ctrl.lock().unwrap().host_if.clone() };
    let Some(host) = host_if else { return };

    match st {
        session_type::A2DP_HW_ENC
        | session_type::LE_AUDIO_HW_ENC
        | session_type::LE_AUDIO_BROADCAST_HW_ENC => {
            // SAFETY: Caller (`StreamOutPrimary.cpp`) passes `const source_metadata_t*`.
            let c_meta = unsafe { &*(metadata as *const CSourceMetadata) };
            let mut tracks = Vec::new();
            if c_meta.track_count > 0 && !c_meta.tracks.is_null() {
                let slice = unsafe {
                    core::slice::from_raw_parts(c_meta.tracks, c_meta.track_count.min(64))
                };
                tracks.reserve(slice.len());
                for t in slice {
                    tracks.push(PlaybackTrackMetadata {
                        usage: AudioUsage(t.usage),
                        contentType: AudioContentType(t.content_type),
                        gain: t.gain,
                        ..Default::default()
                    });
                }
            }
            if let Err(e) = host.updateSourceMetadata(&SourceMetadata { tracks }) {
                debug!("updateSourceMetadata(st={st}) failed: {e:?}");
            }
        }
        session_type::LE_AUDIO_HW_DEC => {
            // SAFETY: Caller (`StreamInPrimary.cpp`) passes `const sink_metadata_t*`.
            let c_meta = unsafe { &*(metadata as *const CSinkMetadata) };
            let mut tracks = Vec::new();
            if c_meta.track_count > 0 && !c_meta.tracks.is_null() {
                let slice = unsafe {
                    core::slice::from_raw_parts(c_meta.tracks, c_meta.track_count.min(64))
                };
                tracks.reserve(slice.len());
                for t in slice {
                    tracks.push(RecordTrackMetadata {
                        source: AudioSource(t.source),
                        gain: t.gain,
                        ..Default::default()
                    });
                }
            }
            if let Err(e) = host.updateSinkMetadata(&SinkMetadata { tracks }) {
                debug!("updateSinkMetadata(st={st}) failed: {e:?}");
            }
        }
        _ => {}
    }
}
