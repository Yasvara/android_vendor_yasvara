// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Zero-overhead in-process C-ABI bridge exported by `btaudio_offload_if.so` for
//! `android.hardware.bluetooth.audio_sw.so` (`IModule/bluetooth` V2).
//!
//! Allows the two AIDL versions (`bluetooth.audio` V6 / `audio.common` V5 vs
//! `audio.core` V2 / `audio.common` V3) to live in separate Fat-LTO Rust libraries
//! while sharing ONE process-wide `SessionRegistry` and zero-copy `MessageQueue<i8>` pool.

use std::time::Duration;

use android_hardware_audio_common::aidl::android::hardware::audio::common::{
    PlaybackTrackMetadata::PlaybackTrackMetadata,
    RecordTrackMetadata::RecordTrackMetadata,
    SinkMetadata::SinkMetadata,
    SourceMetadata::SourceMetadata,
};
use android_media_audio_common_types::aidl::android::media::audio::common::{
    AudioContentType::AudioContentType,
    AudioSource::AudioSource,
    AudioUsage::AudioUsage,
};
use yasvara_bt_audio_core::pcm_neon::copy_pcm_bytes;
use yasvara_bt_audio_core::state::{
    CtrlAck, SwPcmConfig, SwPlaybackTrackMeta, SwPresentationPos, SwRecordTrackMeta,
};

use crate::{ensure_factory_registered, pal_ffi, registry};

const FMQ_RW_TIMEOUT: Duration = Duration::from_millis(50);

#[no_mangle]
pub extern "C" fn yasvara_bt_audio_ensure_factory() -> i32 {
    ensure_factory_registered()
}

#[no_mangle]
pub extern "C" fn yasvara_bt_sw_is_session_ready(st: u32) -> i32 {
    i32::from(registry().is_session_ready(st))
}

#[no_mangle]
pub extern "C" fn yasvara_bt_sw_get_pcm_config(st: u32, out: *mut SwPcmConfig) -> i32 {
    if out.is_null() {
        return -libc::EINVAL;
    }
    let Some(slot) = registry().slot(st) else { return -libc::EINVAL };
    let inner = slot.ctrl.lock().unwrap();
    if let Some(pcm) = inner.pcm_config {
        // SAFETY: Caller provides valid out-pointer.
        unsafe { *out = pcm };
        0
    } else {
        -libc::ENOENT
    }
}

#[no_mangle]
pub extern "C" fn yasvara_bt_sw_start(st: u32, is_low_latency: bool) -> i32 {
    let ack = registry().request_start_stream(st, Some(is_low_latency));
    if ack == CtrlAck::Success { 0 } else { -(ack as i32).max(1) }
}

#[no_mangle]
pub extern "C" fn yasvara_bt_sw_suspend(st: u32) -> i32 {
    let ack = registry().request_suspend_stream(st, true);
    if matches!(ack, CtrlAck::Success | CtrlAck::SktDisconnected) { 0 } else { -1 }
}

#[no_mangle]
pub extern "C" fn yasvara_bt_sw_stop(st: u32) -> i32 {
    registry().request_stop_stream(st)
}

/// Write raw PCM bytes from `IModule/bluetooth` SW output stream into the BT audio data FMQ.
#[no_mangle]
pub extern "C" fn yasvara_bt_sw_write_data(st: u32, buf: *const u8, len: usize) -> usize {
    if buf.is_null() || len == 0 {
        return 0;
    }
    let Some(slot) = registry().slot(st) else { return 0 };
    let mut mq_guard = slot.data_mq.lock().unwrap();
    let Some(mq) = mq_guard.as_mut() else { return 0 };

    // SAFETY: Caller passes valid input slice of `len` bytes.
    let src = unsafe { core::slice::from_raw_parts(buf, len) };

    // Fast path: non-blocking write transaction using NEON128 bulk copy if space is ready.
    let avail = mq.available_to_write() as usize;
    if avail >= len {
        if let Some(mut txn) = mq.write_many(len) {
            let mut written = 0usize;
            while written < len {
                let n = txn.contiguous_count(written);
                if n == 0 {
                    break;
                }
                let dst_ptr = txn.ptr(written) as *mut u8;
                // SAFETY: `ptr(written)` is valid for `n` contiguous bytes inside FMQ SHM.
                let dst = unsafe { core::slice::from_raw_parts_mut(dst_ptr, n) };
                copy_pcm_bytes(&src[written..written + n], dst);
                unsafe { txn.assume_written(n) };
                written += n;
            }
            return written;
        }
    }

    // Fallback: blocking write with bounded timeout so we never stall shutdown.
    let src_i8 = unsafe { core::slice::from_raw_parts(buf as *const i8, len) };
    if mq.write_blocking(src_i8, Some(FMQ_RW_TIMEOUT)) {
        len
    } else {
        0
    }
}

/// Read raw PCM bytes from the BT audio data FMQ into `IModule/bluetooth` SW input stream.
#[no_mangle]
pub extern "C" fn yasvara_bt_sw_read_data(st: u32, buf: *mut u8, len: usize) -> usize {
    if buf.is_null() || len == 0 {
        return 0;
    }
    let Some(slot) = registry().slot(st) else { return 0 };
    let mut mq_guard = slot.data_mq.lock().unwrap();
    let Some(mq) = mq_guard.as_mut() else { return 0 };

    let avail = mq.available_to_read() as usize;
    if avail >= len {
        // SAFETY: Caller passes valid mutable buffer of `len` bytes.
        let dst = unsafe { core::slice::from_raw_parts_mut(buf, len) };
        if let Some(mut txn) = mq.read_many(len) {
            let mut read = 0usize;
            while read < len {
                let n = txn.contiguous_count(read);
                if n == 0 {
                    break;
                }
                let src_ptr = txn.ptr(read) as *const u8;
                // SAFETY: `ptr(read)` is valid for `n` contiguous bytes inside FMQ SHM.
                let src = unsafe { core::slice::from_raw_parts(src_ptr, n) };
                copy_pcm_bytes(src, &mut dst[read..read + n]);
                txn.assume_read(n);
                read += n;
            }
            return read;
        }
    }

    let dst_i8 = unsafe { core::slice::from_raw_parts_mut(buf as *mut i8, len) };
    if mq.read_blocking(dst_i8, Some(FMQ_RW_TIMEOUT)) {
        len
    } else {
        0
    }
}

#[no_mangle]
pub extern "C" fn yasvara_bt_sw_get_presentation_pos(
    st: u32,
    out: *mut SwPresentationPos,
) -> i32 {
    if out.is_null() {
        return -libc::EINVAL;
    }
    if let Some(pos) = registry().get_presentation_position(st) {
        unsafe { *out = pos };
        0
    } else {
        -libc::ENODEV
    }
}

#[no_mangle]
pub extern "C" fn yasvara_bt_sw_update_source_metadata(
    st: u32,
    tracks_ptr: *const SwPlaybackTrackMeta,
    count: usize,
) -> i32 {
    let Some(slot) = registry().slot(st) else { return -libc::EINVAL };
    let host_if = { slot.ctrl.lock().unwrap().host_if.clone() };
    let Some(host) = host_if else { return -libc::ENODEV };

    let mut tracks = Vec::new();
    if count > 0 && !tracks_ptr.is_null() {
        let slice = unsafe { core::slice::from_raw_parts(tracks_ptr, count.min(64)) };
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
    if host.updateSourceMetadata(&SourceMetadata { tracks }).is_ok() { 0 } else { -1 }
}

#[no_mangle]
pub extern "C" fn yasvara_bt_sw_update_sink_metadata(
    st: u32,
    tracks_ptr: *const SwRecordTrackMeta,
    count: usize,
) -> i32 {
    let Some(slot) = registry().slot(st) else { return -libc::EINVAL };
    let host_if = { slot.ctrl.lock().unwrap().host_if.clone() };
    let Some(host) = host_if else { return -libc::ENODEV };

    let mut tracks = Vec::new();
    if count > 0 && !tracks_ptr.is_null() {
        let slice = unsafe { core::slice::from_raw_parts(tracks_ptr, count.min(64)) };
        tracks.reserve(slice.len());
        for t in slice {
            tracks.push(RecordTrackMetadata {
                source: AudioSource(t.source),
                gain: t.gain,
                ..Default::default()
            });
        }
    }
    if host.updateSinkMetadata(&SinkMetadata { tracks }).is_ok() { 0 } else { -1 }
}

#[no_mangle]
pub extern "C" fn yasvara_bt_sw_get_latency_modes(
    st: u32,
    out_modes: *mut u32,
    max_modes: usize,
) -> usize {
    let mut count = 0usize;
    let _ = pal_ffi::audio_stream_get_supported_latency_modes_api(
        st,
        &mut count,
        max_modes,
        out_modes,
    );
    count
}

#[no_mangle]
pub extern "C" fn yasvara_bt_sw_set_latency_mode(st: u32, mode: u32) -> i32 {
    pal_ffi::audio_stream_set_latency_mode_api(st, mode)
}
