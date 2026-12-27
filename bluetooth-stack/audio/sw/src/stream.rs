// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Pure-Rust AIDL V2 `IStreamOut`, `IStreamIn`, `IStreamCommon`, and RT FMQ worker thread.
//!
//! Zero-polling `FUTEX_WAIT_BITSET` EventFlag loop + pre-allocated scratch buffers +
//! ARMv9.2 NEON128 PCM transfer and click-free linear gain ramping.

use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use android_hardware_audio_common::aidl::android::hardware::audio::common::{
    AudioOffloadMetadata::AudioOffloadMetadata,
    SinkMetadata::SinkMetadata,
    SourceMetadata::SourceMetadata,
};
use android_hardware_audio_core::aidl::android::hardware::audio::core::{
    IModule::{
        OpenInputStreamReturn::OpenInputStreamReturn,
        OpenOutputStreamReturn::OpenOutputStreamReturn,
    },
    IStreamCommon::{BnStreamCommon, IStreamCommon},
    IStreamIn::{BnStreamIn, IStreamIn, MicrophoneDirection::MicrophoneDirection},
    IStreamOut::{BnStreamOut, IStreamOut},
    StreamDescriptor::{
        AudioBuffer::AudioBuffer,
        Command::Command,
        DrainMode::DrainMode,
        Position::Position,
        Reply::Reply,
        State::State,
        StreamDescriptor,
    },
    VendorParameter::VendorParameter,
};
use android_hardware_audio_effect::aidl::android::hardware::audio::effect::IEffect::IEffect;
use android_media_audio_common_types::aidl::android::media::audio::common::{
    AudioDualMonoMode::AudioDualMonoMode,
    AudioLatencyMode::AudioLatencyMode,
    AudioPlaybackRate::AudioPlaybackRate,
    MicrophoneDynamicInfo::MicrophoneDynamicInfo,
};
use binder::{BinderFeatures, ExceptionCode, Interface, Status, Strong};
use fmq::MessageQueue;
use log::{debug, error, warn};
use yasvara_bt_audio_core::pcm_neon::{apply_gain_ramp_s16, copy_pcm_bytes};
use yasvara_bt_audio_core::state::{
    SwPlaybackTrackMeta, SwPresentationPos, SwRecordTrackMeta, session_type,
};

use crate::bridge;
use crate::module::BtControlState;

const FMQ_NOT_EMPTY: u32 = 1 << 1;
const HAL_EXIT_BIT: u32 = 1 << 31;
const FUTEX_WAIT_BITSET: libc::c_int = 9;
const FUTEX_WAKE_BITSET: libc::c_int = 10;

const STATUS_OK: i32 = 0;
const STATUS_BAD_VALUE: i32 = -22;
const STATUS_INVALID_OPERATION: i32 = -38;

#[derive(Clone, Copy, Debug)]
pub struct StreamParams {
    pub port_config_id: i32,
    pub sw_session: u32,
    pub is_input: bool,
    pub sample_rate_hz: u32,
    pub channels: u32,
    pub bits_per_sample: u32,
    pub frame_size_bytes: u32,
    pub buffer_size_frames: usize,
    pub nominal_latency_ms: i32,
}

struct SharedStreamState {
    params: StreamParams,
    bt_ctrl: Arc<BtControlState>,
    stop: AtomicBool,
    frames_transferred: AtomicU64,
    /// Target linear gain encoded as `f32::to_bits()` (used for NEON128 smooth gain ramp).
    target_gain_bits: AtomicU32,
    cmd_ef_ptr: AtomicU64,
    worker: Mutex<Option<JoinHandle<()>>>,
}

impl SharedStreamState {
    fn is_profile_enabled(&self) -> bool {
        if self.params.sw_session == session_type::A2DP_SW_ENC {
            self.bt_ctrl.a2dp_enabled.load(Ordering::Acquire)
        } else if session_type::is_le_audio(self.params.sw_session) {
            self.bt_ctrl.le_enabled.load(Ordering::Acquire)
        } else {
            true
        }
    }

    fn signal_exit(&self) {
        self.stop.store(true, Ordering::Release);
        let addr = self.cmd_ef_ptr.load(Ordering::Acquire) as *const AtomicU32;
        if !addr.is_null() {
            // SAFETY: `cmd_ef_ptr` points to `command_mq`'s EventFlag word while worker is alive.
            unsafe {
                let ef = &*addr;
                let old = ef.fetch_or(HAL_EXIT_BIT, Ordering::Release);
                if (old & HAL_EXIT_BIT) == 0 {
                    libc::syscall(
                        libc::SYS_futex,
                        addr,
                        FUTEX_WAKE_BITSET,
                        i32::MAX,
                        core::ptr::null::<libc::timespec>(),
                        core::ptr::null::<u32>(),
                        HAL_EXIT_BIT,
                    );
                }
            }
        }
    }

    fn shutdown(&self) {
        self.signal_exit();
        if let Some(handle) = self.worker.lock().unwrap().take() {
            let _ = handle.join();
        }
        if let Some(b) = bridge() {
            let _ = (b.stop)(self.params.sw_session);
        }
    }
}

pub fn open_output_stream(
    params: StreamParams,
    bt_ctrl: Arc<BtControlState>,
    initial_meta: &SourceMetadata,
) -> binder::Result<OpenOutputStreamReturn> {
    let (shared, desc) = spawn_stream_worker(params, bt_ctrl)?;
    let common = BnStreamCommon::new_binder(
        StreamCommonImpl { shared: Arc::clone(&shared) },
        BinderFeatures::default(),
    );
    let out = BnStreamOut::new_binder(
        StreamOutImpl { shared, common },
        BinderFeatures::default(),
    );
    let _ = forward_source_metadata(params.sw_session, initial_meta);
    Ok(OpenOutputStreamReturn { stream: Some(out), desc })
}

pub fn open_input_stream(
    params: StreamParams,
    bt_ctrl: Arc<BtControlState>,
    initial_meta: &SinkMetadata,
) -> binder::Result<OpenInputStreamReturn> {
    let (shared, desc) = spawn_stream_worker(params, bt_ctrl)?;
    let common = BnStreamCommon::new_binder(
        StreamCommonImpl { shared: Arc::clone(&shared) },
        BinderFeatures::default(),
    );
    let input = BnStreamIn::new_binder(
        StreamInImpl { shared, common },
        BinderFeatures::default(),
    );
    let _ = forward_sink_metadata(params.sw_session, initial_meta);
    Ok(OpenInputStreamReturn { stream: Some(input), desc })
}

fn spawn_stream_worker(
    params: StreamParams,
    bt_ctrl: Arc<BtControlState>,
) -> binder::Result<(Arc<SharedStreamState>, StreamDescriptor)> {
    let buf_bytes = (params.buffer_size_frames * params.frame_size_bytes as usize).max(1024);
    let command_mq = MessageQueue::<Command>::new(1, true);
    let reply_mq = MessageQueue::<Reply>::new(1, true);
    let data_mq = MessageQueue::<i8>::new(buf_bytes, true);

    let desc = StreamDescriptor {
        command: command_mq.dupe_desc(),
        reply: reply_mq.dupe_desc(),
        frameSizeBytes: params.frame_size_bytes as i32,
        bufferSizeFrames: params.buffer_size_frames as i64,
        audio: AudioBuffer::Fmq(data_mq.dupe_desc()),
    };

    let ef_addr = command_mq
        .event_flag_word()
        .map(|w| (w as *const AtomicU32) as u64)
        .unwrap_or(0);

    let shared = Arc::new(SharedStreamState {
        params,
        bt_ctrl,
        stop: AtomicBool::new(false),
        frames_transferred: AtomicU64::new(0),
        target_gain_bits: AtomicU32::new(1.0f32.to_bits()),
        cmd_ef_ptr: AtomicU64::new(ef_addr),
        worker: Mutex::new(None),
    });

    let thread_name = if params.is_input { "bt_sw_in" } else { "bt_sw_out" }.to_string();
    let worker_shared = Arc::clone(&shared);
    let handle = thread::Builder::new()
        .name(thread_name)
        .spawn(move || {
            stream_worker_loop(worker_shared, command_mq, reply_mq, data_mq, buf_bytes);
        })
        .map_err(|_| Status::new_exception(ExceptionCode::ILLEGAL_STATE, None))?;

    *shared.worker.lock().unwrap() = Some(handle);
    Ok((shared, desc))
}

/// Wait on `command_mq` with zero polling using `FUTEX_WAIT_BITSET` until a command or exit arrives.
fn wait_next_command(
    shared: &SharedStreamState,
    command_mq: &mut MessageQueue<Command>,
) -> Option<Command> {
    loop {
        if shared.stop.load(Ordering::Acquire) {
            return None;
        }
        if let Some(mut reader) = command_mq.read() {
            match reader.try_read() {
                Ok(Some(cmd)) => return Some(cmd),
                Ok(None) => {}
                Err(_) => warn!("Invalid Command bit pattern in FMQ"),
            }
        }
        let Some(ef) = command_mq.event_flag_word() else {
            thread::sleep(Duration::from_millis(2));
            continue;
        };
        let mask = FMQ_NOT_EMPTY | HAL_EXIT_BIT;
        let old = ef.fetch_and(!mask, Ordering::AcqRel);
        if (old & HAL_EXIT_BIT) != 0 || shared.stop.load(Ordering::Acquire) {
            return None;
        }
        if (old & FMQ_NOT_EMPTY) != 0 {
            continue;
        }
        let expected = old & !mask;
        unsafe {
            libc::syscall(
                libc::SYS_futex,
                ef as *const AtomicU32,
                FUTEX_WAIT_BITSET,
                expected,
                core::ptr::null::<libc::timespec>(),
                core::ptr::null::<u32>(),
                mask,
            );
        }
    }
}

fn uptime_ns() -> i64 {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    unsafe {
        libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts);
    }
    ts.tv_sec.saturating_mul(1_000_000_000).saturating_add(ts.tv_nsec)
}

fn stream_worker_loop(
    shared: Arc<SharedStreamState>,
    mut command_mq: MessageQueue<Command>,
    mut reply_mq: MessageQueue<Reply>,
    mut data_mq: MessageQueue<i8>,
    buf_bytes: usize,
) {
    let params = shared.params;
    let frame_size = params.frame_size_bytes as usize;
    // Pre-allocate scratch buffer ONCE outside the hot loop (zero per-burst heap allocs).
    let mut scratch = vec![0u8; buf_bytes];
    let mut state = State::STANDBY;
    let mut cur_gain = 1.0f32;
    let mut cached_remote_delay_ms = params.nominal_latency_ms;
    let mut last_pos_sec: u64 = u64::MAX;

    while let Some(cmd) = wait_next_command(&shared, &mut command_mq) {
        let mut reply = Reply {
            status: STATUS_BAD_VALUE,
            fmqByteCount: 0,
            observable: Position { frames: -1, timeNs: -1 },
            hardware: Position { frames: -1, timeNs: -1 },
            latencyMs: cached_remote_delay_ms,
            xrunFrames: 0,
            state,
        };

        match cmd {
            Command::HalReservedExit(cookie) => {
                if cookie == 0 {
                    reply.status = STATUS_OK;
                    reply.state = state;
                    let _ = reply_mq.write_blocking(&[reply], Some(Duration::from_millis(50)));
                    break;
                }
                continue;
            }
            Command::GetStatus(_) => {
                reply.status = STATUS_OK;
                reply.observable = Position {
                    frames: shared.frames_transferred.load(Ordering::Relaxed) as i64,
                    timeNs: uptime_ns(),
                };
            }
            Command::Start(_) => {
                let next = match (params.is_input, state) {
                    (_, State::STANDBY) => Some(State::IDLE),
                    (true, State::DRAINING) => Some(State::ACTIVE),
                    (false, State::PAUSED) => Some(State::ACTIVE),
                    (false, State::DRAIN_PAUSED) => Some(State::DRAINING),
                    (false, State::TRANSFER_PAUSED) => Some(State::TRANSFERRING),
                    _ => None,
                };
                if let Some(ns) = next {
                    if shared.is_profile_enabled() {
                        if let Some(b) = bridge() {
                            if (b.is_session_ready)(params.sw_session) != 0 {
                                let _ = (b.start)(params.sw_session, false);
                            }
                        }
                    }
                    state = ns;
                    reply.status = STATUS_OK;
                    reply.observable = Position {
                        frames: shared.frames_transferred.load(Ordering::Relaxed) as i64,
                        timeNs: uptime_ns(),
                    };
                } else {
                    reply.status = STATUS_INVALID_OPERATION;
                }
            }
            Command::Burst(req_bytes) => {
                if req_bytes >= 0 && state != State::ERROR {
                    let req = (req_bytes as usize).min(scratch.len());
                    let actual_bytes = if params.is_input {
                        handle_input_burst(
                            &shared,
                            &mut data_mq,
                            &mut scratch,
                            req,
                            frame_size,
                            &mut cached_remote_delay_ms,
                            &mut last_pos_sec,
                        )
                    } else {
                        handle_output_burst(
                            &shared,
                            &mut data_mq,
                            &mut scratch,
                            req,
                            frame_size,
                            &mut cur_gain,
                            &mut cached_remote_delay_ms,
                            &mut last_pos_sec,
                        )
                    };
                    let frames = (actual_bytes / frame_size) as u64;
                    let total_frames =
                        shared.frames_transferred.fetch_add(frames, Ordering::Relaxed) + frames;
                    reply.status = STATUS_OK;
                    reply.fmqByteCount = actual_bytes as i32;
                    reply.latencyMs = cached_remote_delay_ms;
                    reply.observable = Position {
                        frames: total_frames as i64,
                        timeNs: uptime_ns(),
                    };
                    state = match state {
                        State::STANDBY | State::PAUSED | State::DRAIN_PAUSED if !params.is_input => {
                            State::PAUSED
                        }
                        State::DRAINING if params.is_input => State::STANDBY,
                        _ => State::ACTIVE,
                    };
                }
            }
            Command::Drain(mode) => {
                let valid_mode = if params.is_input {
                    mode == DrainMode::DRAIN_UNSPECIFIED
                } else {
                    mode == DrainMode::DRAIN_ALL || mode == DrainMode::DRAIN_EARLY_NOTIFY
                };
                if valid_mode && state == State::ACTIVE {
                    state = if params.is_input { State::DRAINING } else { State::IDLE };
                    reply.status = STATUS_OK;
                    reply.observable = Position {
                        frames: shared.frames_transferred.load(Ordering::Relaxed) as i64,
                        timeNs: uptime_ns(),
                    };
                } else {
                    reply.status = STATUS_INVALID_OPERATION;
                }
            }
            Command::Standby(_) => {
                if state == State::IDLE {
                    if let Some(b) = bridge() {
                        let _ = (b.suspend)(params.sw_session);
                    }
                    state = State::STANDBY;
                    reply.status = STATUS_OK;
                    reply.observable = Position {
                        frames: shared.frames_transferred.load(Ordering::Relaxed) as i64,
                        timeNs: uptime_ns(),
                    };
                } else {
                    reply.status = STATUS_INVALID_OPERATION;
                }
            }
            Command::Pause(_) => {
                if state == State::ACTIVE || state == State::DRAINING {
                    if let Some(b) = bridge() {
                        let _ = (b.suspend)(params.sw_session);
                    }
                    state = if state == State::DRAINING { State::DRAIN_PAUSED } else { State::PAUSED };
                    reply.status = STATUS_OK;
                    reply.observable = Position {
                        frames: shared.frames_transferred.load(Ordering::Relaxed) as i64,
                        timeNs: uptime_ns(),
                    };
                } else {
                    reply.status = STATUS_INVALID_OPERATION;
                }
            }
            Command::Flush(_) => {
                if state == State::PAUSED || state == State::DRAIN_PAUSED {
                    state = if params.is_input { State::STANDBY } else { State::IDLE };
                    reply.status = STATUS_OK;
                    reply.observable = Position {
                        frames: shared.frames_transferred.load(Ordering::Relaxed) as i64,
                        timeNs: uptime_ns(),
                    };
                } else {
                    reply.status = STATUS_INVALID_OPERATION;
                }
            }
        }

        reply.state = state;
        if !reply_mq.write_blocking(&[reply], Some(Duration::from_millis(500))) {
            error!("SW BT stream reply_mq write failed; exiting worker");
            break;
        }
    }

    // Clear EventFlag pointer BEFORE dropping `command_mq` so `signal_exit()` never touches freed memory.
    shared.cmd_ef_ptr.store(0, Ordering::Release);
    debug!("SW BT stream worker exited cleanly (st={})", params.sw_session);
}

#[allow(clippy::too_many_arguments)]
fn handle_output_burst(
    shared: &SharedStreamState,
    data_mq: &mut MessageQueue<i8>,
    scratch: &mut [u8],
    req_bytes: usize,
    frame_size: usize,
    cur_gain: &mut f32,
    cached_delay_ms: &mut i32,
    last_pos_sec: &mut u64,
) -> usize {
    let avail = data_mq.available_to_read() as usize;
    let to_read = avail.min(req_bytes).min(scratch.len());
    let aligned = (to_read / frame_size) * frame_size;
    if aligned == 0 {
        return 0;
    }

    // Zero-alloc NEON128 read from audioserver DataMQ.
    if let Some(mut txn) = data_mq.read_many(aligned) {
        let mut off = 0usize;
        while off < aligned {
            let n = txn.contiguous_count(off);
            if n == 0 {
                break;
            }
            let src = unsafe { core::slice::from_raw_parts(txn.ptr(off) as *const u8, n) };
            copy_pcm_bytes(src, &mut scratch[off..off + n]);
            txn.assume_read(n);
            off += n;
        }
    }

    // Apply click-free NEON128 smooth gain ramp if S16 PCM and volume changed.
    let target_gain = f32::from_bits(shared.target_gain_bits.load(Ordering::Relaxed));
    if shared.params.bits_per_sample == 16
        && ((*cur_gain - 1.0).abs() > 1e-6 || (target_gain - 1.0).abs() > 1e-6)
    {
        let sample_count = aligned / 2;
        // SAFETY: `scratch` is allocated by `Vec<u8>` (aligned >= 8 on aarch64) and length is even.
        let samples = unsafe {
            core::slice::from_raw_parts_mut(scratch.as_mut_ptr() as *mut i16, sample_count)
        };
        apply_gain_ramp_s16(samples, *cur_gain, target_gain);
        *cur_gain = target_gain;
    }

    let st = shared.params.sw_session;
    let ready = shared.is_profile_enabled()
        && bridge().is_some_and(|b| (b.is_session_ready)(st) != 0);
    if !ready {
        // Pace cleanly to real-time so AudioFlinger doesn't spin when BT is suspended/VTS.
        let us = ((aligned / frame_size) as u64 * 1_000_000) / u64::from(shared.params.sample_rate_hz.max(8_000));
        thread::sleep(Duration::from_micros(us.min(20_000)));
        return aligned;
    }

    let written = bridge().map_or(0, |b| (b.write_data)(st, scratch.as_ptr(), aligned));
    maybe_refresh_delay(shared, cached_delay_ms, last_pos_sec);
    (written / frame_size) * frame_size
}

fn handle_input_burst(
    shared: &SharedStreamState,
    data_mq: &mut MessageQueue<i8>,
    scratch: &mut [u8],
    req_bytes: usize,
    frame_size: usize,
    cached_delay_ms: &mut i32,
    last_pos_sec: &mut u64,
) -> usize {
    let space = data_mq.available_to_write() as usize;
    let to_write = space.min(req_bytes).min(scratch.len());
    let aligned = (to_write / frame_size) * frame_size;
    if aligned == 0 {
        return 0;
    }

    let st = shared.params.sw_session;
    let ready = shared.is_profile_enabled()
        && bridge().is_some_and(|b| (b.is_session_ready)(st) != 0);
    let actual = if ready {
        let n = bridge().map_or(0, |b| (b.read_data)(st, scratch.as_mut_ptr(), aligned));
        maybe_refresh_delay(shared, cached_delay_ms, last_pos_sec);
        (n / frame_size) * frame_size
    } else {
        scratch[..aligned].fill(0);
        let us = ((aligned / frame_size) as u64 * 1_000_000) / u64::from(shared.params.sample_rate_hz.max(8_000));
        thread::sleep(Duration::from_micros(us.min(20_000)));
        aligned
    };

    if actual > 0 {
        if let Some(mut txn) = data_mq.write_many(actual) {
            let mut off = 0usize;
            while off < actual {
                let n = txn.contiguous_count(off);
                if n == 0 {
                    break;
                }
                let dst = unsafe { core::slice::from_raw_parts_mut(txn.ptr(off) as *mut u8, n) };
                copy_pcm_bytes(&scratch[off..off + n], dst);
                unsafe { txn.assume_written(n) };
                off += n;
            }
        }
    }
    actual
}

fn maybe_refresh_delay(
    shared: &SharedStreamState,
    cached_delay_ms: &mut i32,
    last_pos_sec: &mut u64,
) {
    let sec = shared.frames_transferred.load(Ordering::Relaxed)
        / u64::from(shared.params.sample_rate_hz.max(8_000));
    if sec != *last_pos_sec {
        *last_pos_sec = sec;
        let mut pos = SwPresentationPos::default();
        if bridge().is_some_and(|b| (b.get_presentation_pos)(shared.params.sw_session, &mut pos) == 0)
            && pos.remote_delay_ns > 0
        {
            *cached_delay_ms = (pos.remote_delay_ns / 1_000_000).clamp(1, 2000) as i32;
        }
    }
}

fn forward_source_metadata(sw_session: u32, meta: &SourceMetadata) -> i32 {
    let tracks: Vec<SwPlaybackTrackMeta> = meta
        .tracks
        .iter()
        .map(|t| SwPlaybackTrackMeta {
            usage: t.usage.0,
            content_type: t.contentType.0,
            gain: t.gain,
        })
        .collect();
    bridge().map_or(-1, |b| (b.update_source_metadata)(sw_session, tracks.as_ptr(), tracks.len()))
}

fn forward_sink_metadata(sw_session: u32, meta: &SinkMetadata) -> i32 {
    let tracks: Vec<SwRecordTrackMeta> = meta
        .tracks
        .iter()
        .map(|t| SwRecordTrackMeta {
            source: t.source.0,
            gain: t.gain,
            dest_device: 0,
            dest_device_address: [0; 32],
        })
        .collect();
    bridge().map_or(-1, |b| (b.update_sink_metadata)(sw_session, tracks.as_ptr(), tracks.len()))
}

struct StreamCommonImpl {
    shared: Arc<SharedStreamState>,
}

impl Interface for StreamCommonImpl {}

impl Drop for StreamCommonImpl {
    fn drop(&mut self) {
        self.shared.shutdown();
    }
}

impl IStreamCommon for StreamCommonImpl {
    fn close(&self) -> binder::Result<()> {
        self.shared.shutdown();
        Ok(())
    }

    fn prepareToClose(&self) -> binder::Result<()> {
        self.shared.signal_exit();
        if let Some(b) = bridge() {
            let _ = (b.stop)(self.shared.params.sw_session);
        }
        Ok(())
    }

    fn updateHwAvSyncId(&self, _hw_av_sync_id: i32) -> binder::Result<()> {
        Ok(())
    }

    fn getVendorParameters(&self, _ids: &[String]) -> binder::Result<Vec<VendorParameter>> {
        Ok(Vec::new())
    }

    fn setVendorParameters(
        &self,
        _parameters: &[VendorParameter],
        _async: bool,
    ) -> binder::Result<()> {
        Ok(())
    }

    fn addEffect(&self, _effect: &Strong<dyn IEffect>) -> binder::Result<()> {
        Err(Status::new_exception(ExceptionCode::UNSUPPORTED_OPERATION, None))
    }

    fn removeEffect(&self, _effect: &Strong<dyn IEffect>) -> binder::Result<()> {
        Err(Status::new_exception(ExceptionCode::UNSUPPORTED_OPERATION, None))
    }
}

struct StreamOutImpl {
    shared: Arc<SharedStreamState>,
    common: Strong<dyn IStreamCommon>,
}

impl Interface for StreamOutImpl {}

impl IStreamOut for StreamOutImpl {
    fn getStreamCommon(&self) -> binder::Result<Strong<dyn IStreamCommon>> {
        Ok(self.common.clone())
    }

    fn updateMetadata(&self, source_metadata: &SourceMetadata) -> binder::Result<()> {
        let _ = forward_source_metadata(self.shared.params.sw_session, source_metadata);
        Ok(())
    }

    fn updateOffloadMetadata(&self, _offload_metadata: &AudioOffloadMetadata) -> binder::Result<()> {
        Err(Status::new_exception(ExceptionCode::UNSUPPORTED_OPERATION, None))
    }

    fn getHwVolume(&self) -> binder::Result<Vec<f32>> {
        let g = f32::from_bits(self.shared.target_gain_bits.load(Ordering::Relaxed));
        Ok(vec![g; self.shared.params.channels as usize])
    }

    fn setHwVolume(&self, channel_volumes: &[f32]) -> binder::Result<()> {
        if let Some(&v) = channel_volumes.first() {
            let clamped = v.clamp(0.0, 1.0);
            self.shared.target_gain_bits.store(clamped.to_bits(), Ordering::Relaxed);
        }
        Ok(())
    }

    fn getAudioDescriptionMixLevel(&self) -> binder::Result<f32> {
        Err(Status::new_exception(ExceptionCode::UNSUPPORTED_OPERATION, None))
    }

    fn setAudioDescriptionMixLevel(&self, _level_db: f32) -> binder::Result<()> {
        Err(Status::new_exception(ExceptionCode::UNSUPPORTED_OPERATION, None))
    }

    fn getDualMonoMode(&self) -> binder::Result<AudioDualMonoMode> {
        Err(Status::new_exception(ExceptionCode::UNSUPPORTED_OPERATION, None))
    }

    fn setDualMonoMode(&self, _mode: AudioDualMonoMode) -> binder::Result<()> {
        Err(Status::new_exception(ExceptionCode::UNSUPPORTED_OPERATION, None))
    }

    fn getRecommendedLatencyModes(&self) -> binder::Result<Vec<AudioLatencyMode>> {
        let mut raw = [0u32; 8];
        let count = bridge().map_or(0, |b| {
            (b.get_latency_modes)(self.shared.params.sw_session, raw.as_mut_ptr(), raw.len())
        });
        let modes = raw[..count]
            .iter()
            .filter_map(|&m| match m {
                0 => Some(AudioLatencyMode::FREE),
                1 => Some(AudioLatencyMode::LOW),
                2 => Some(AudioLatencyMode::DYNAMIC_SPATIAL_AUDIO_SOFTWARE),
                3 => Some(AudioLatencyMode::DYNAMIC_SPATIAL_AUDIO_HARDWARE),
                _ => None,
            })
            .collect();
        Ok(modes)
    }

    fn setLatencyMode(&self, mode: AudioLatencyMode) -> binder::Result<()> {
        let m = match mode {
            AudioLatencyMode::FREE => 0,
            AudioLatencyMode::LOW => 1,
            AudioLatencyMode::DYNAMIC_SPATIAL_AUDIO_SOFTWARE => 2,
            AudioLatencyMode::DYNAMIC_SPATIAL_AUDIO_HARDWARE => 3,
            _ => return Err(Status::new_exception(ExceptionCode::ILLEGAL_ARGUMENT, None)),
        };
        if bridge().is_some_and(|b| (b.set_latency_mode)(self.shared.params.sw_session, m) == 0) {
            Ok(())
        } else {
            Err(Status::new_exception(ExceptionCode::ILLEGAL_STATE, None))
        }
    }

    fn getPlaybackRateParameters(&self) -> binder::Result<AudioPlaybackRate> {
        Err(Status::new_exception(ExceptionCode::UNSUPPORTED_OPERATION, None))
    }

    fn setPlaybackRateParameters(&self, _playback_rate: &AudioPlaybackRate) -> binder::Result<()> {
        Err(Status::new_exception(ExceptionCode::UNSUPPORTED_OPERATION, None))
    }

    fn selectPresentation(&self, _presentation_id: i32, _program_id: i32) -> binder::Result<()> {
        Err(Status::new_exception(ExceptionCode::UNSUPPORTED_OPERATION, None))
    }
}

struct StreamInImpl {
    shared: Arc<SharedStreamState>,
    common: Strong<dyn IStreamCommon>,
}

impl Interface for StreamInImpl {}

impl IStreamIn for StreamInImpl {
    fn getStreamCommon(&self) -> binder::Result<Strong<dyn IStreamCommon>> {
        Ok(self.common.clone())
    }

    fn getActiveMicrophones(&self) -> binder::Result<Vec<MicrophoneDynamicInfo>> {
        Err(Status::new_exception(ExceptionCode::UNSUPPORTED_OPERATION, None))
    }

    fn getMicrophoneDirection(&self) -> binder::Result<MicrophoneDirection> {
        Err(Status::new_exception(ExceptionCode::UNSUPPORTED_OPERATION, None))
    }

    fn setMicrophoneDirection(&self, _direction: MicrophoneDirection) -> binder::Result<()> {
        Err(Status::new_exception(ExceptionCode::UNSUPPORTED_OPERATION, None))
    }

    fn getMicrophoneFieldDimension(&self) -> binder::Result<f32> {
        Err(Status::new_exception(ExceptionCode::UNSUPPORTED_OPERATION, None))
    }

    fn setMicrophoneFieldDimension(&self, _zoom: f32) -> binder::Result<()> {
        Err(Status::new_exception(ExceptionCode::UNSUPPORTED_OPERATION, None))
    }

    fn updateMetadata(&self, sink_metadata: &SinkMetadata) -> binder::Result<()> {
        let _ = forward_sink_metadata(self.shared.params.sw_session, sink_metadata);
        Ok(())
    }

    fn getHwGain(&self) -> binder::Result<Vec<f32>> {
        Err(Status::new_exception(ExceptionCode::UNSUPPORTED_OPERATION, None))
    }

    fn setHwGain(&self, _channel_gains: &[f32]) -> binder::Result<()> {
        Err(Status::new_exception(ExceptionCode::UNSUPPORTED_OPERATION, None))
    }
}
