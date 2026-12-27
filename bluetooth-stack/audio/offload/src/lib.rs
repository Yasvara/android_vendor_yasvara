// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Yasvara OS 17 clean-room Rust Bluetooth Audio AIDL V6 Provider + Qualcomm PAL Offload Bridge
//! (`btaudio_offload_if.so`).
//!
//! Single process-wide `SessionRegistry` shared between:
//! 1. `IBluetoothAudioProviderFactory/default` (AIDL V6, bound by `com.android.bt`)
//! 2. Qualcomm PAL / AudioCoreHAL C-ABI offload symbols (`pal_ffi.rs`)
//! 3. Software BT Audio Core HAL `android.hardware.bluetooth.audio_sw.so` (`sw_bridge.rs`)

pub mod capabilities;
pub mod pal_ffi;
pub mod provider;
pub mod sw_bridge;

use std::collections::VecDeque;
use std::sync::{Arc, Condvar, Mutex, Once, OnceLock};
use std::time::{Duration, Instant};

use android_hardware_bluetooth_audio::aidl::android::hardware::bluetooth::audio::{
    AudioConfiguration::AudioConfiguration,
    ChannelMode::ChannelMode,
    CodecConfiguration::CodecSpecific::CodecSpecific,
    CodecType::CodecType,
    IBluetoothAudioPort::IBluetoothAudioPort,
    IBluetoothAudioProviderFactory::BnBluetoothAudioProviderFactory,
    LatencyMode::LatencyMode,
    LeAudioCodecConfiguration::LeAudioCodecConfiguration,
    SessionType::SessionType,
};
use binder::{BinderFeatures, DeathRecipient, IBinder, Strong};
use fmq::MessageQueue;
use log::{debug, error, info, warn};
use yasvara_bt_audio_core::pal_codecs::{
    CODEC_TYPE_APTX_AD_QLEA, CODEC_TYPE_APTX_AD_R4, CODEC_TYPE_LC3, Lc3Cfg, Lc3StreamMap,
    LdacAbrProfile, MAX_LC3_STREAM_MAP, PalCodecStorage,
};
use yasvara_bt_audio_core::state::{
    CtrlAck, MAX_SESSIONS, ReconfigState, StreamState, SwPcmConfig, SwPresentationPos,
    compute_sw_fmq_bytes, session_type,
};

/// AudioCoreHAL `A2dpExtension::reconfig_cb` signature.
pub type ReconfigCallback = extern "C" fn(session_type: u32, state: i32) -> i32;

const START_ACK_TIMEOUT: Duration = Duration::from_millis(4500);
const SUSPEND_ACK_TIMEOUT: Duration = Duration::from_millis(2500);

/// Mutable per-session control state guarded by its own per-session `Mutex`.
pub struct SessionInner {
    pub state: StreamState,
    pub owner_provider_id: u64,
    pub reconfig_pending: bool,
    pub host_if: Option<Strong<dyn IBluetoothAudioPort>>,
    pub death_recipient: Option<DeathRecipient>,
    pub pcm_config: Option<SwPcmConfig>,
    pub supported_latency_modes: Vec<LatencyMode>,
    pub low_latency_allowed: bool,
    pub le_peer_delay_us: i32,
    pub ack_pending: bool,
    pub last_ack: CtrlAck,
    pub ack_seq: u64,
    pub codec_storage: Box<PalCodecStorage>,
}

impl Default for SessionInner {
    fn default() -> Self {
        Self {
            state: StreamState::Disconnected,
            owner_provider_id: 0,
            reconfig_pending: false,
            host_if: None,
            death_recipient: None,
            pcm_config: None,
            supported_latency_modes: Vec::new(),
            low_latency_allowed: false,
            le_peer_delay_us: 0,
            ack_pending: false,
            last_ack: CtrlAck::Unknown,
            ack_seq: 0,
            codec_storage: Box::new(PalCodecStorage::default()),
        }
    }
}

/// Independent per-session slot with decoupled control-plane and SW FMQ data-plane locks.
pub struct SessionSlot {
    pub ctrl: Mutex<SessionInner>,
    pub ack_cv: Condvar,
    /// Decoupled SW PCM data FMQ lock so audio data transfers never contend with Binder control RPCs.
    pub data_mq: Mutex<Option<MessageQueue<i8>>>,
}

impl Default for SessionSlot {
    fn default() -> Self {
        Self {
            ctrl: Mutex::new(SessionInner::default()),
            ack_cv: Condvar::new(),
            data_mq: Mutex::new(None),
        }
    }
}

struct ReconfigQueue {
    cb: Option<ReconfigCallback>,
    pending: VecDeque<(u32, ReconfigState)>,
}

/// Process-wide singleton registry for all Bluetooth audio sessions.
pub struct SessionRegistry {
    slots: [SessionSlot; MAX_SESSIONS],
    reconfig: Mutex<ReconfigQueue>,
    reconfig_cv: Condvar,
}

impl SessionRegistry {
    fn new() -> Arc<Self> {
        let reg = Arc::new(Self {
            slots: std::array::from_fn(|_| SessionSlot::default()),
            reconfig: Mutex::new(ReconfigQueue { cb: None, pending: VecDeque::new() }),
            reconfig_cv: Condvar::new(),
        });
        let worker_reg = Arc::clone(&reg);
        if let Err(e) = std::thread::Builder::new()
            .name("bt_reconfig_cb".to_string())
            .spawn(move || worker_reg.reconfig_worker_loop())
        {
            error!("Failed to spawn bt_reconfig_cb thread: {e}");
        }
        reg
    }

    fn reconfig_worker_loop(&self) {
        loop {
            let item = {
                let mut guard = self.reconfig.lock().unwrap();
                while guard.pending.is_empty() {
                    guard = self.reconfig_cv.wait(guard).unwrap();
                }
                let next = guard.pending.pop_front();
                (next, guard.cb)
            };
            if let (Some((st, state)), Some(cb)) = item {
                info!("Dispatching reconfig_cb(session={st}, state={state:?})");
                let rc = cb(st, state as i32);
                info!("reconfig_cb(session={st}, state={state:?}) -> {rc}");
            }
        }
    }

    #[inline]
    pub fn slot(&self, st: u32) -> Option<&SessionSlot> {
        self.slots.get(st as usize)
    }

    pub fn set_reconfig_cb(&self, cb: Option<ReconfigCallback>) {
        let mut guard = self.reconfig.lock().unwrap();
        guard.cb = cb;
    }

    pub fn post_reconfig(&self, st: u32, state: ReconfigState) {
        let mut guard = self.reconfig.lock().unwrap();
        if guard.cb.is_some() {
            guard.pending.push_back((st, state));
            self.reconfig_cv.notify_one();
        }
    }

    /// Start a Bluetooth audio session (called by `IBluetoothAudioProvider::startSession`).
    pub fn start_session(
        self: &Arc<Self>,
        st: u32,
        provider_id: u64,
        host_if: Strong<dyn IBluetoothAudioPort>,
        audio_config: &AudioConfiguration,
        supported_latency_modes: Vec<LatencyMode>,
    ) -> Result<fmq::MQDescriptor<i8, fmq::SynchronizedReadWrite>, binder::Status> {
        let slot = self.slot(st).ok_or_else(|| {
            binder::Status::new_exception(binder::ExceptionCode::ILLEGAL_ARGUMENT, None)
        })?;

        // Build SW FMQ if this is a software datapath session.
        let (mq_opt, mq_desc) = if session_type::is_software(st) {
            let pcm = extract_pcm_config(audio_config).ok_or_else(|| {
                warn!("startSession(SW st={st}) missing pcmConfig");
                binder::Status::new_exception(binder::ExceptionCode::ILLEGAL_ARGUMENT, None)
            })?;
            let ch = if pcm.channel_mode == 1 { 1 } else { 2 };
            let bytes = compute_sw_fmq_bytes(
                st,
                pcm.sample_rate_hz.max(8_000) as u32,
                ch,
                pcm.bits_per_sample.max(16) as u32,
                pcm.data_interval_us.max(0) as u32,
            );
            let mq = MessageQueue::<i8>::new(bytes, true);
            let desc = mq.dupe_desc();
            info!(
                "startSession(SW st={st}): sr={} ch_mode={} bps={} interval={}us fmq_bytes={bytes}",
                pcm.sample_rate_hz, pcm.channel_mode, pcm.bits_per_sample, pcm.data_interval_us
            );
            (Some(mq), desc)
        } else {
            (None, fmq::MQDescriptor::<i8, fmq::SynchronizedReadWrite>::default())
        };

        // Attach death recipient to auto-cleanup if com.android.bt crashes/restarts.
        let reg_weak = Arc::downgrade(self);
        let mut dr = DeathRecipient::new(move || {
            warn!("IBluetoothAudioPort died for session {st}; cleaning up");
            if let Some(reg) = reg_weak.upgrade() {
                reg.end_session_if_owner(st, provider_id);
            }
        });
        let mut binder_obj = host_if.as_binder();
        if let Err(e) = binder_obj.link_to_death(&mut dr) {
            warn!("link_to_death failed for session {st}: {e:?}");
        }

        let was_reconfig;
        {
            let mut inner = slot.ctrl.lock().unwrap();
            was_reconfig = inner.reconfig_pending || inner.state == StreamState::WaitForReconfig;
            inner.reconfig_pending = false;
            inner.owner_provider_id = provider_id;
            inner.host_if = Some(host_if);
            inner.death_recipient = Some(dr);
            inner.supported_latency_modes = supported_latency_modes;
            inner.low_latency_allowed = false;
            inner.ack_pending = false;
            inner.last_ack = CtrlAck::Success;
            inner.pcm_config = extract_pcm_config(audio_config);
            update_pal_codec_storage(&mut inner, st, audio_config);
            inner.state = StreamState::Stopped;
            slot.ack_cv.notify_all();
        }
        {
            let mut mq_guard = slot.data_mq.lock().unwrap();
            *mq_guard = mq_opt;
        }

        info!(
            "Session {st} started (hw_offload={}, was_reconfig={was_reconfig})",
            session_type::is_hardware_offload(st)
        );
        if was_reconfig && session_type::is_hardware_offload(st) {
            self.post_reconfig(st, ReconfigState::SessionResume);
        }
        Ok(mq_desc)
    }

    /// End a Bluetooth audio session only if owned by `provider_id` (used by `Drop` / `DeathRecipient`).
    pub fn end_session_if_owner(&self, st: u32, provider_id: u64) {
        let Some(slot) = self.slot(st) else { return };
        let should_resume;
        {
            let mut inner = slot.ctrl.lock().unwrap();
            if inner.owner_provider_id != provider_id || inner.state == StreamState::Disconnected {
                return;
            }
            // Match stock `session_resp_cb`: NEVER post `SessionSuspend` on session end!
            // Posting `SessionSuspend` on disconnect/codec-switch leaves PAL's
            // `param_bt_a2dp.a2dp_suspended` permanently wedged at `true` on reconnect.
            // Conversely, if we previously emitted `SessionSuspend` (`reconfig_pending`),
            // emit the matching `SessionResume` so PAL is never left stuck suspended.
            should_resume = inner.reconfig_pending;
            inner.reconfig_pending = false;
            inner.host_if = None;
            inner.death_recipient = None;
            inner.pcm_config = None;
            inner.supported_latency_modes.clear();
            inner.state = StreamState::Disconnected;
            inner.ack_pending = false;
            inner.last_ack = CtrlAck::SktDisconnected;
            inner.ack_seq = inner.ack_seq.wrapping_add(1);
            inner.codec_storage.active_format = yasvara_bt_audio_core::pal_codecs::CODEC_TYPE_INVALID;
            slot.ack_cv.notify_all();
        }
        {
            let mut mq_guard = slot.data_mq.lock().unwrap();
            *mq_guard = None;
        }
        info!("Session {st} ended (resumed_pending_reconfig={should_resume})");
        if should_resume && session_type::is_hardware_offload(st) {
            self.post_reconfig(st, ReconfigState::SessionResume);
        }
    }

    /// End a Bluetooth audio session unconditionally (called by `IBluetoothAudioProvider::endSession`).
    pub fn end_session(&self, st: u32) {
        let Some(slot) = self.slot(st) else { return };
        let should_resume;
        {
            let mut inner = slot.ctrl.lock().unwrap();
            should_resume = inner.reconfig_pending;
            inner.reconfig_pending = false;
            inner.host_if = None;
            inner.death_recipient = None;
            inner.pcm_config = None;
            inner.supported_latency_modes.clear();
            inner.state = StreamState::Disconnected;
            inner.ack_pending = false;
            inner.last_ack = CtrlAck::SktDisconnected;
            inner.ack_seq = inner.ack_seq.wrapping_add(1);
            inner.codec_storage.active_format = yasvara_bt_audio_core::pal_codecs::CODEC_TYPE_INVALID;
            slot.ack_cv.notify_all();
        }
        {
            let mut mq_guard = slot.data_mq.lock().unwrap();
            *mq_guard = None;
        }
        info!("Session {st} ended (resumed_pending_reconfig={should_resume})");
        if should_resume && session_type::is_hardware_offload(st) {
            self.post_reconfig(st, ReconfigState::SessionResume);
        }
    }

    /// Notify PAL resume if stream closed while `reconfig_pending` was active
    /// (matches stock `audio_stream_close` `0x1303c..0x13070`).
    pub fn on_stream_closed(&self, st: u32) {
        let Some(slot) = self.slot(st) else { return };
        let should_resume = {
            let mut inner = slot.ctrl.lock().unwrap();
            let was = inner.reconfig_pending;
            inner.reconfig_pending = false;
            was
        };
        if should_resume && session_type::is_hardware_offload(st) {
            self.post_reconfig(st, ReconfigState::SessionResume);
        }
    }

    /// Update live audio configuration (e.g., A2DP codec change or LE Audio stream map change).
    pub fn update_audio_config(&self, st: u32, audio_config: &AudioConfiguration) {
        let Some(slot) = self.slot(st) else { return };
        let should_resume = {
            let mut inner = slot.ctrl.lock().unwrap();
            inner.pcm_config = extract_pcm_config(audio_config);
            update_pal_codec_storage(&mut inner, st, audio_config);
            let was = inner.reconfig_pending;
            inner.reconfig_pending = false;
            was
        };
        info!("Session {st} audio configuration updated (resumed_pending_reconfig={should_resume})");
        if should_resume && session_type::is_hardware_offload(st) {
            self.post_reconfig(st, ReconfigState::SessionResume);
        }
    }

    /// Handle `IBluetoothAudioProvider::streamStarted(status)`.
    pub fn on_stream_started(&self, st: u32, status_raw: i32) {
        let Some(slot) = self.slot(st) else { return };
        let ack = CtrlAck::from_bt_audio_status(status_raw);
        let reconfig_action;
        {
            let mut inner = slot.ctrl.lock().unwrap();
            inner.last_ack = ack;
            inner.ack_pending = false;
            inner.ack_seq = inner.ack_seq.wrapping_add(1);
            inner.state = inner.state.on_start_ack(ack);
            reconfig_action = if ack == CtrlAck::Reconfiguration {
                if !inner.reconfig_pending {
                    inner.reconfig_pending = true;
                    Some(ReconfigState::SessionSuspend)
                } else {
                    None
                }
            } else if ack == CtrlAck::Success && inner.reconfig_pending {
                inner.reconfig_pending = false;
                Some(ReconfigState::SessionResume)
            } else {
                None
            };
            slot.ack_cv.notify_all();
        }
        debug!("Session {st} streamStarted ACK={ack:?}");
        if let Some(action) = reconfig_action {
            if session_type::is_hardware_offload(st) {
                self.post_reconfig(st, action);
            }
        }
    }

    /// Handle `IBluetoothAudioProvider::streamSuspended(status)`.
    pub fn on_stream_suspended(&self, st: u32, status_raw: i32) {
        let Some(slot) = self.slot(st) else { return };
        let ack = CtrlAck::from_bt_audio_status(status_raw);
        let reconfig_action;
        {
            let mut inner = slot.ctrl.lock().unwrap();
            inner.last_ack = ack;
            inner.ack_pending = false;
            inner.ack_seq = inner.ack_seq.wrapping_add(1);
            let is_suspend = matches!(inner.state, StreamState::Stopping | StreamState::Suspended);
            inner.state = inner.state.on_suspend_ack(is_suspend, ack);
            reconfig_action = if ack == CtrlAck::Reconfiguration {
                if !inner.reconfig_pending {
                    inner.reconfig_pending = true;
                    Some(ReconfigState::SessionSuspend)
                } else {
                    None
                }
            } else if ack == CtrlAck::Success && inner.reconfig_pending {
                inner.reconfig_pending = false;
                Some(ReconfigState::SessionResume)
            } else {
                None
            };
            slot.ack_cv.notify_all();
        }
        debug!("Session {st} streamSuspended ACK={ack:?}");
        if let Some(action) = reconfig_action {
            if session_type::is_hardware_offload(st) {
                self.post_reconfig(st, action);
            }
        }
    }

    /// Handle `IBluetoothAudioProvider::setLowLatencyModeAllowed(allowed)`.
    pub fn set_low_latency_allowed(&self, st: u32, allowed: bool) {
        let Some(slot) = self.slot(st) else { return };
        let mut inner = slot.ctrl.lock().unwrap();
        inner.low_latency_allowed = allowed;
    }

    /// Request `IBluetoothAudioPort::startStream(is_low_latency)` and block for ACK.
    pub fn request_start_stream(&self, st: u32, low_latency_override: Option<bool>) -> CtrlAck {
        let Some(slot) = self.slot(st) else { return CtrlAck::Failure };
        let (host_if, is_ll, seq_before) = {
            let mut inner = slot.ctrl.lock().unwrap();
            if inner.state == StreamState::Started {
                return CtrlAck::Success;
            }
            if inner.state == StreamState::WaitForReconfig {
                return CtrlAck::Reconfiguration;
            }
            let Some(host) = inner.host_if.clone() else {
                return CtrlAck::SktDisconnected;
            };
            inner.state = StreamState::Starting;
            inner.ack_pending = true;
            inner.last_ack = CtrlAck::Pending;
            let seq = inner.ack_seq;
            let ll = low_latency_override.unwrap_or(inner.low_latency_allowed);
            (host, ll, seq)
        };

        if let Err(e) = host_if.startStream(is_ll) {
            error!("IBluetoothAudioPort::startStream(st={st}) IPC failed: {e:?}");
            let mut inner = slot.ctrl.lock().unwrap();
            inner.ack_pending = false;
            inner.state = StreamState::Stopped;
            return CtrlAck::Failure;
        }

        let deadline = Instant::now() + START_ACK_TIMEOUT;
        let mut inner = slot.ctrl.lock().unwrap();
        while inner.ack_pending && inner.ack_seq == seq_before {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                warn!("startStream(st={st}) timed out waiting for ACK");
                inner.ack_pending = false;
                inner.state = StreamState::Stopped;
                return CtrlAck::Unknown;
            }
            let (g, wait_res) = slot.ack_cv.wait_timeout(inner, rem).unwrap();
            inner = g;
            if wait_res.timed_out() && inner.ack_pending && inner.ack_seq == seq_before {
                warn!("startStream(st={st}) condvar timeout");
                inner.ack_pending = false;
                inner.state = StreamState::Stopped;
                return CtrlAck::Unknown;
            }
        }
        inner.last_ack
    }

    /// Request `IBluetoothAudioPort::suspendStream()` and block for ACK.
    pub fn request_suspend_stream(&self, st: u32, mark_suspended: bool) -> CtrlAck {
        let Some(slot) = self.slot(st) else { return CtrlAck::Failure };
        let (host_if, seq_before) = {
            let mut inner = slot.ctrl.lock().unwrap();
            if matches!(inner.state, StreamState::Stopped | StreamState::Suspended | StreamState::Disconnected) {
                if mark_suspended && inner.state == StreamState::Stopped {
                    inner.state = StreamState::Suspended;
                }
                return CtrlAck::Success;
            }
            let Some(host) = inner.host_if.clone() else {
                inner.state = StreamState::Disconnected;
                return CtrlAck::SktDisconnected;
            };
            inner.state = if mark_suspended { StreamState::Suspended } else { StreamState::Stopping };
            inner.ack_pending = true;
            inner.last_ack = CtrlAck::Pending;
            (host, inner.ack_seq)
        };

        if let Err(e) = host_if.suspendStream() {
            error!("IBluetoothAudioPort::suspendStream(st={st}) IPC failed: {e:?}");
            let mut inner = slot.ctrl.lock().unwrap();
            inner.ack_pending = false;
            inner.state = StreamState::Stopped;
            return CtrlAck::Failure;
        }

        let deadline = Instant::now() + SUSPEND_ACK_TIMEOUT;
        let mut inner = slot.ctrl.lock().unwrap();
        while inner.ack_pending && inner.ack_seq == seq_before {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                warn!("suspendStream(st={st}) timed out waiting for ACK");
                inner.ack_pending = false;
                inner.state = if mark_suspended { StreamState::Suspended } else { StreamState::Stopped };
                return CtrlAck::Unknown;
            }
            let (g, wait_res) = slot.ack_cv.wait_timeout(inner, rem).unwrap();
            inner = g;
            if wait_res.timed_out() && inner.ack_pending && inner.ack_seq == seq_before {
                inner.ack_pending = false;
                inner.state = if mark_suspended { StreamState::Suspended } else { StreamState::Stopped };
                return CtrlAck::Unknown;
            }
        }
        if inner.last_ack == CtrlAck::Success {
            inner.state = if mark_suspended { StreamState::Suspended } else { StreamState::Stopped };
        }
        inner.last_ack
    }

    /// Request `IBluetoothAudioPort::stopStream()` (non-blocking teardown for SW streams).
    pub fn request_stop_stream(&self, st: u32) -> i32 {
        let Some(slot) = self.slot(st) else { return -1 };
        let host_if = {
            let mut inner = slot.ctrl.lock().unwrap();
            if inner.state == StreamState::Disconnected {
                return 0;
            }
            inner.state = StreamState::Stopped;
            inner.host_if.clone()
        };
        if let Some(host) = host_if {
            let _ = host.stopStream();
        }
        0
    }

    /// Query `IBluetoothAudioPort::getPresentationPosition()`.
    pub fn get_presentation_position(&self, st: u32) -> Option<SwPresentationPos> {
        let slot = self.slot(st)?;
        let host_if = { slot.ctrl.lock().unwrap().host_if.clone() }?;
        let pos = host_if.getPresentationPosition().ok()?;
        Some(SwPresentationPos {
            remote_delay_ns: pos.remoteDeviceAudioDelayNanos,
            transmitted_octets: pos.transmittedOctets,
            tv_sec: pos.transmittedOctetsTimestamp.tvSec,
            tv_nsec: pos.transmittedOctetsTimestamp.tvNSec,
        })
    }

    pub fn is_session_ready(&self, st: u32) -> bool {
        let Some(slot) = self.slot(st) else { return false };
        let inner = slot.ctrl.lock().unwrap();
        inner.host_if.is_some() && inner.state != StreamState::Disconnected
    }

    /// Wait up to `timeout` for a session to become ready (zero polling, woken by `start_session`).
    pub fn wait_for_session_ready(&self, st: u32, timeout: Duration) -> bool {
        let Some(slot) = self.slot(st) else { return false };
        let deadline = Instant::now() + timeout;
        let mut inner = slot.ctrl.lock().unwrap();
        while inner.host_if.is_none() || inner.state == StreamState::Disconnected {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return false;
            }
            let (g, res) = slot.ack_cv.wait_timeout(inner, rem).unwrap();
            inner = g;
            if res.timed_out() {
                break;
            }
        }
        inner.host_if.is_some() && inner.state != StreamState::Disconnected
    }
}

static REGISTRY: OnceLock<Arc<SessionRegistry>> = OnceLock::new();
static LOGGER_ONCE: Once = Once::new();
static FACTORY_ONCE: Once = Once::new();

pub fn init_logging() {
    LOGGER_ONCE.call_once(|| {
        android_logger::init_once(
            android_logger::Config::default()
                .with_tag("YasvaraBtAudio")
                .with_max_level(log::LevelFilter::Info),
        );
    });
}

pub fn registry() -> &'static Arc<SessionRegistry> {
    REGISTRY.get_or_init(SessionRegistry::new)
}

/// Idempotently register `android.hardware.bluetooth.audio.IBluetoothAudioProviderFactory/default` (V6).
pub fn ensure_factory_registered() -> i32 {
    init_logging();
    let _ = registry();
    let mut rc = 0;
    FACTORY_ONCE.call_once(|| {
        let factory = provider::BluetoothAudioProviderFactory::new(Arc::clone(registry()));
        let service = BnBluetoothAudioProviderFactory::new_binder(
            factory,
            BinderFeatures::default(),
        );
        const SERVICE_NAME: &str =
            "android.hardware.bluetooth.audio.IBluetoothAudioProviderFactory/default";
        match binder::add_service(SERVICE_NAME, service.as_binder()) {
            Ok(()) => {
                info!("Registered {SERVICE_NAME} (AIDL V6, pure Rust)");
            }
            Err(e) => {
                error!("Failed to register {SERVICE_NAME}: {e:?}");
                rc = -1;
            }
        }
    });
    rc
}

fn extract_pcm_config(cfg: &AudioConfiguration) -> Option<SwPcmConfig> {
    if let AudioConfiguration::PcmConfig(pcm) = cfg {
        Some(SwPcmConfig {
            sample_rate_hz: pcm.sampleRateHz,
            channel_mode: pcm.channelMode.0,
            bits_per_sample: pcm.bitsPerSample,
            _pad0: [0; 2],
            data_interval_us: pcm.dataIntervalUs,
        })
    } else {
        None
    }
}

fn channel_mode_count(mode: ChannelMode) -> u16 {
    match mode {
        ChannelMode::MONO => 1,
        _ => 2,
    }
}

pub(crate) fn read_bool_prop(key: &str, default: bool) -> bool {
    rustutils::android::system_properties::read_bool(key, default).unwrap_or(default)
}

fn read_ldac_abr_profile() -> LdacAbrProfile {
    let val = rustutils::android::system_properties::read("persist.yasvara.bt.ldac_abr_profile")
        .ok()
        .flatten()
        .unwrap_or_default();
    LdacAbrProfile::from_prop(&val)
}

/// Translate AIDL V6 `AudioConfiguration` into pinned `PalCodecStorage` (zero heap allocations).
fn update_pal_codec_storage(inner: &mut SessionInner, st: u32, cfg: &AudioConfiguration) {
    let storage = &mut *inner.codec_storage;
    match cfg {
        AudioConfiguration::A2dpConfig(a2dp) => {
            let bitrate = a2dp.encodedAudioBitrate.max(0) as u32;
            let mtu = a2dp.peerMtu.max(0) as u32;
            match (&a2dp.codecType, &a2dp.config) {
                (&CodecType::SBC, CodecSpecific::SbcConfig(sbc)) => {
                    storage.set_sbc(
                        sbc.sampleRateHz.max(0) as u32,
                        sbc.channelMode.0,
                        sbc.blockLength.max(4) as u8,
                        sbc.numSubbands.max(4) as u8,
                        sbc.allocMethod.0,
                        sbc.bitsPerSample.max(16) as u8,
                        sbc.minBitpool.clamp(2, 250) as u8,
                        sbc.maxBitpool.clamp(2, 250) as u8,
                        bitrate,
                    );
                    info!(
                        "A2DP SBC config: sr={} ch={} sub={} blk={} alloc={} bps={} pool=[{},{}] br={}",
                        storage.sbc.sampling_rate,
                        storage.sbc.channels,
                        storage.sbc.subband,
                        storage.sbc.blk_len,
                        storage.sbc.alloc,
                        storage.sbc.bits_per_sample,
                        storage.sbc.min_bitpool,
                        storage.sbc.max_bitpool,
                        storage.sbc.bitrate,
                    );
                }
                (&CodecType::AAC, CodecSpecific::AacConfig(aac)) => {
                    // Match stock QTI `btaudio_offload_if.so`: AAC ABR is gated strictly on
                    // `persist.vendor.qcom.bluetooth.aac_abr_support` (default false on onyx).
                    // Enabling ABR when ADSP/TWS expects non-ABR causes `lib_bt_bundle` to omit
                    // `PARAM_ID_REAL_MODULE_ID` and switch GKV to `AAC_ABR` feedback mode.
                    let abr_enabled =
                        read_bool_prop("persist.vendor.qcom.bluetooth.aac_abr_support", false);
                    let vbr_enabled = aac.variableBitRateEnabled
                        && read_bool_prop("persist.vendor.qcom.bluetooth.aac_vbr_ctl.enabled", true);
                    storage.set_aac(
                        aac.sampleRateHz.max(0) as u32,
                        channel_mode_count(aac.channelMode),
                        aac.bitsPerSample.max(16) as u8,
                        bitrate,
                        mtu,
                        vbr_enabled,
                        abr_enabled,
                    );
                    info!(
                        "A2DP AAC config: sr={} ch={} bps={} br={} mtu={} fmt_flag={} enc_mode={} vbr={} abr={}",
                        storage.aac.sampling_rate,
                        storage.aac.channels,
                        storage.aac.bits_per_sample,
                        storage.aac.bitrate,
                        storage.aac.frame_ctl.ctl_value,
                        storage.aac.format_flag,
                        storage.aac.enc_mode,
                        storage.aac_vbr_ctl.ctl_value,
                        storage.aac_abr_ctl.is_abr_enabled,
                    );
                }
                (&CodecType::LDAC, CodecSpecific::LdacConfig(ldac)) => {
                    let abr_profile = read_ldac_abr_profile();
                    storage.set_ldac_with_profile(
                        ldac.sampleRateHz.max(0) as u32,
                        ldac.channelMode.0,
                        ldac.qualityIndex.0,
                        ldac.bitsPerSample.max(16) as u8,
                        bitrate,
                        mtu,
                        abr_profile,
                    );
                    info!(
                        "A2DP LDAC config: sr={} ch_mode={} bps={} br={} mtu={} q_idx={} abr={} profile={abr_profile:?}",
                        storage.ldac.sampling_rate,
                        storage.ldac.channel_mode,
                        storage.ldac.bits_per_sample,
                        storage.ldac.bit_rate,
                        storage.ldac.mtu,
                        ldac.qualityIndex.0,
                        storage.ldac.is_abr_enabled,
                    );
                }
                (&CodecType::APTX, CodecSpecific::AptxConfig(aptx)) => {
                    storage.set_aptx(
                        false,
                        aptx.sampleRateHz.max(0) as u32,
                        channel_mode_count(aptx.channelMode) as u8,
                        aptx.bitsPerSample.max(16) as u8,
                        bitrate,
                    );
                }
                (&CodecType::APTX_HD, CodecSpecific::AptxConfig(aptx)) => {
                    storage.set_aptx(
                        true,
                        aptx.sampleRateHz.max(0) as u32,
                        channel_mode_count(aptx.channelMode) as u8,
                        aptx.bitsPerSample.max(24) as u8,
                        bitrate,
                    );
                }
                (&CodecType::APTX_ADAPTIVE, CodecSpecific::AptxAdaptiveConfig(ad)) => {
                    let r2_1 = read_bool_prop("persist.vendor.qcom.bluetooth.aptxadaptiver2_1_support", true);
                    let sink_buf = [
                        ad.sinkBufferingMs.minLowLatency as u8,
                        ad.sinkBufferingMs.maxLowLatency as u8,
                        ad.sinkBufferingMs.minHighQuality as u8,
                        ad.sinkBufferingMs.maxHighQuality as u8,
                        ad.sinkBufferingMs.minTws as u8,
                        ad.sinkBufferingMs.maxTws as u8,
                    ];
                    let ttp = [
                        ad.ttp.lowLowLatency as u8,
                        ad.ttp.highLowLatency as u8,
                        ad.ttp.lowHighQuality as u8,
                        ad.ttp.highHighQuality as u8,
                        ad.ttp.lowTws as u8,
                        ad.ttp.highTws as u8,
                    ];
                    let stream_bytes: Vec<u8> =
                        ad.aptxAdaptiveConfigStream.iter().map(|&b| b as u8).collect();
                    storage.set_aptx_adaptive(
                        ad.sampleRateHz.max(0) as u32,
                        mtu,
                        ad.channelMode.0,
                        sink_buf,
                        ad.aptxMode.0 as u32,
                        ttp,
                        ad.bitsPerSample.max(16) as u8,
                        ad.inputMode.0 as u32,
                        ad.inputFadeDurationMs.max(0) as u32,
                        &stream_bytes,
                        r2_1,
                    );
                }
                _ => {
                    warn!("Unhandled A2DP codecType={:?} for PAL offload", a2dp.codecType);
                }
            }
        }
        AudioConfiguration::LeAudioConfig(le) => {
            inner.le_peer_delay_us = le.peerDelayUs;
            let codec_fmt = match le.codecType {
                CodecType::APTX_ADAPTIVE_LE => CODEC_TYPE_APTX_AD_QLEA,
                CodecType::APTX_ADAPTIVE_LEX => CODEC_TYPE_APTX_AD_R4,
                _ => CODEC_TYPE_LC3,
            };
            let is_decode = matches!(
                st,
                session_type::LE_AUDIO_HW_DEC | session_type::LE_AUDIO_PERIPHERAL_HW_DEC
            );
            let mut lc3_cfg = Lc3Cfg {
                api_version: 0x21,
                sampling_freq: 48_000,
                max_octets_per_frame: 100,
                frame_duration: 10_000,
                bit_depth: 24,
                num_blocks: 1,
                default_q_level: 0,
                vendor_specific: [0; 16],
                _pad0: [0; 3],
                mode: 1, // Unicast
            };
            if let LeAudioCodecConfiguration::Lc3Config(lc3) = &le.leAudioCodecConfig {
                lc3_cfg.sampling_freq = lc3.samplingFrequencyHz.max(8_000) as u32;
                lc3_cfg.max_octets_per_frame = lc3.octetsPerFrame.max(20) as u32;
                lc3_cfg.frame_duration = lc3.frameDurationUs.max(7_500) as u32;
                lc3_cfg.bit_depth = (lc3.pcmBitDepth.max(16)) as u32;
                lc3_cfg.num_blocks = (lc3.blocksPerSdu.max(1)) as u32;
            }
            if let Some(meta) = &le.vendorSpecificMetadata {
                let copy_len = meta.len().min(16);
                for i in 0..copy_len {
                    lc3_cfg.vendor_specific[i] = meta[i] as u8;
                }
            }
            let mut maps = [Lc3StreamMap::default(); MAX_LC3_STREAM_MAP];
            let mut count = 0usize;
            for (idx, entry) in le.streamMap.iter().enumerate() {
                if !entry.isStreamActive || count >= MAX_LC3_STREAM_MAP {
                    continue;
                }
                maps[count] = Lc3StreamMap {
                    audio_location: entry.audioChannelAllocation as u32,
                    stream_id: idx as u8,
                    direction: u8::from(is_decode),
                    _pad0: [0; 2],
                };
                count += 1;
            }
            if is_decode {
                let dec_ch = count.clamp(1, 2) as u32;
                storage.set_lc3_decoder(lc3_cfg, dec_ch, &maps[..count], codec_fmt);
            } else {
                storage.set_lc3_encoder(lc3_cfg, &maps[..count], codec_fmt);
            }
        }
        AudioConfiguration::LeAudioBroadcastConfig(bcast) => {
            let mut lc3_cfg = Lc3Cfg {
                api_version: 0x21,
                sampling_freq: 48_000,
                max_octets_per_frame: 100,
                frame_duration: 10_000,
                bit_depth: 24,
                num_blocks: 1,
                default_q_level: 3, // Broadcast
                vendor_specific: [0; 16],
                _pad0: [0; 3],
                mode: 2, // Broadcast
            };
            let mut maps = [Lc3StreamMap::default(); MAX_LC3_STREAM_MAP];
            let mut count = 0usize;
            for (idx, entry) in bcast.streamMap.iter().enumerate() {
                if count == 0 {
                    if let LeAudioCodecConfiguration::Lc3Config(lc3) = &entry.leAudioCodecConfig {
                        lc3_cfg.sampling_freq = lc3.samplingFrequencyHz.max(8_000) as u32;
                        lc3_cfg.max_octets_per_frame = lc3.octetsPerFrame.max(20) as u32;
                        lc3_cfg.frame_duration = lc3.frameDurationUs.max(7_500) as u32;
                        lc3_cfg.bit_depth = (lc3.pcmBitDepth.max(16)) as u32;
                        lc3_cfg.num_blocks = (lc3.blocksPerSdu.max(1)) as u32;
                    }
                }
                if count < MAX_LC3_STREAM_MAP {
                    maps[count] = Lc3StreamMap {
                        audio_location: entry.audioChannelAllocation as u32,
                        stream_id: idx as u8,
                        direction: 0,
                        _pad0: [0; 2],
                    };
                    count += 1;
                }
            }
            storage.set_lc3_encoder(lc3_cfg, &maps[..count], CODEC_TYPE_LC3);
        }
        AudioConfiguration::A2dp(_) => {
            warn!("Received unhandled V4 AudioConfiguration::A2dp for st={st}");
        }
        AudioConfiguration::PcmConfig(_) | AudioConfiguration::HfpConfig(_) => {}
    }
}

pub fn session_type_to_u32(st: SessionType) -> u32 {
    st.0.max(0) as u32
}
