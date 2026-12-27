// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Pure-Rust AIDL V2 `android.hardware.audio.core.IModule/bluetooth`, `IBluetoothA2dp`,
//! and `IBluetoothLe` implementing AOSP's exact Bluetooth SW audio port & route topology.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use android_hardware_audio_core::aidl::android::hardware::audio::core::{
    AudioPatch::AudioPatch,
    AudioRoute::AudioRoute,
    IBluetooth::IBluetooth,
    IBluetoothA2dp::{BnBluetoothA2dp, IBluetoothA2dp},
    IBluetoothLe::{BnBluetoothLe, IBluetoothLe},
    IModule::{
        self as imodule_mod,
        IModule,
        OpenInputStreamArguments::OpenInputStreamArguments,
        OpenInputStreamReturn::OpenInputStreamReturn,
        OpenOutputStreamArguments::OpenOutputStreamArguments,
        OpenOutputStreamReturn::OpenOutputStreamReturn,
        ScreenRotation::ScreenRotation,
        SupportedPlaybackRateFactors::SupportedPlaybackRateFactors,
    },
    ITelephony::ITelephony,
    ModuleDebug::ModuleDebug,
    VendorParameter::VendorParameter,
};
use android_hardware_audio_core_sounddose::aidl::android::hardware::audio::core::sounddose::ISoundDose::ISoundDose;
use android_hardware_audio_effect::aidl::android::hardware::audio::effect::IEffect::IEffect;
use android_media_audio_common_types::aidl::android::media::audio::common::{
    AudioChannelLayout::{self as acl_mod, AudioChannelLayout},
    AudioDevice::AudioDevice,
    AudioDeviceAddress::AudioDeviceAddress,
    AudioDeviceDescription::{self as desc_mod, AudioDeviceDescription},
    AudioDeviceType::AudioDeviceType,
    AudioFormatDescription::AudioFormatDescription,
    AudioFormatType::AudioFormatType,
    AudioGain::AudioGain,
    AudioGainConfig::AudioGainConfig,
    AudioIoFlags::AudioIoFlags,
    AudioMMapPolicyInfo::AudioMMapPolicyInfo,
    AudioMMapPolicyType::AudioMMapPolicyType,
    AudioMode::AudioMode,
    AudioPort::AudioPort,
    AudioPortConfig::AudioPortConfig,
    AudioPortDeviceExt::AudioPortDeviceExt,
    AudioPortExt::AudioPortExt,
    AudioPortMixExt::AudioPortMixExt,
    AudioPortMixExtUseCase::AudioPortMixExtUseCase,
    AudioProfile::AudioProfile,
    ExtraAudioDescriptor::ExtraAudioDescriptor,
    Int::Int,
    MicrophoneInfo::MicrophoneInfo,
    PcmType::PcmType,
};
use binder::{BinderFeatures, ExceptionCode, Interface, Status, Strong};
use log::{debug, info, warn};
use yasvara_bt_audio_core::state::{SwPcmConfig, session_type};

use crate::bridge;
use crate::stream::{StreamParams, open_input_stream, open_output_stream};

/// Shared enable/disable flags controlled by `IBluetoothA2dp` and `IBluetoothLe`.
pub struct BtControlState {
    pub a2dp_enabled: AtomicBool,
    pub le_enabled: AtomicBool,
}

impl Default for BtControlState {
    fn default() -> Self {
        Self {
            a2dp_enabled: AtomicBool::new(true),
            le_enabled: AtomicBool::new(true),
        }
    }
}

struct BluetoothA2dpImpl {
    ctrl: Arc<BtControlState>,
}

impl Interface for BluetoothA2dpImpl {}

impl IBluetoothA2dp for BluetoothA2dpImpl {
    fn isEnabled(&self) -> binder::Result<bool> {
        Ok(self.ctrl.a2dp_enabled.load(Ordering::Acquire))
    }

    fn setEnabled(&self, enabled: bool) -> binder::Result<()> {
        info!("IBluetoothA2dp::setEnabled({enabled})");
        self.ctrl.a2dp_enabled.store(enabled, Ordering::Release);
        if !enabled {
            if let Some(b) = bridge() {
                let _ = (b.suspend)(session_type::A2DP_SW_ENC);
            }
        }
        Ok(())
    }

    fn supportsOffloadReconfiguration(&self) -> binder::Result<bool> {
        Ok(false)
    }

    fn reconfigureOffload(&self, _parameters: &[VendorParameter]) -> binder::Result<()> {
        Err(Status::new_exception(ExceptionCode::UNSUPPORTED_OPERATION, None))
    }
}

struct BluetoothLeImpl {
    ctrl: Arc<BtControlState>,
}

impl Interface for BluetoothLeImpl {}

impl IBluetoothLe for BluetoothLeImpl {
    fn isEnabled(&self) -> binder::Result<bool> {
        Ok(self.ctrl.le_enabled.load(Ordering::Acquire))
    }

    fn setEnabled(&self, enabled: bool) -> binder::Result<()> {
        info!("IBluetoothLe::setEnabled({enabled})");
        self.ctrl.le_enabled.store(enabled, Ordering::Release);
        if !enabled {
            if let Some(b) = bridge() {
                let _ = (b.suspend)(session_type::LE_AUDIO_SW_ENC);
                let _ = (b.suspend)(session_type::LE_AUDIO_SW_DEC);
            }
        }
        Ok(())
    }

    fn supportsOffloadReconfiguration(&self) -> binder::Result<bool> {
        Ok(false)
    }

    fn reconfigureOffload(&self, _parameters: &[VendorParameter]) -> binder::Result<()> {
        Err(Status::new_exception(ExceptionCode::UNSUPPORTED_OPERATION, None))
    }
}

struct ModuleState {
    next_id: i32,
    simulate_device_connections: bool,
    ports: Vec<AudioPort>,
    routes: Vec<AudioRoute>,
    port_configs: Vec<AudioPortConfig>,
    patches: Vec<AudioPatch>,
    /// Connected dynamic device port id -> SW `SessionType` id.
    connected_sessions: HashMap<i32, u32>,
    /// Mix port config id -> connected device port id (via active patch).
    mix_to_device: HashMap<i32, i32>,
    /// Active open stream port config ids -> active count.
    open_streams: HashMap<i32, usize>,
    next_av_sync_id: i32,
}

impl ModuleState {
    fn new() -> Self {
        let a2dp_profiles = || {
            vec![make_pcm_profile(
                PcmType::INT_16_BIT,
                &[acl_mod::LAYOUT_STEREO],
                &[44_100, 48_000, 88_200, 96_000],
            )]
        };
        let hearing_aid_profiles = vec![make_pcm_profile(
            PcmType::INT_16_BIT,
            &[acl_mod::LAYOUT_STEREO],
            &[16_000, 24_000],
        )];

        // Exact AOSP `getBluetoothConfiguration(false)` topology (Configuration.cpp).
        let bt_a2dp_out = make_device_port(
            1,
            "BT A2DP Out",
            AudioDeviceType::OUT_DEVICE,
            desc_mod::CONNECTION_BT_A2DP,
            false,
            a2dp_profiles(),
        );
        let bt_a2dp_hp = make_device_port(
            2,
            "BT A2DP Headphones",
            AudioDeviceType::OUT_HEADPHONE,
            desc_mod::CONNECTION_BT_A2DP,
            false,
            a2dp_profiles(),
        );
        let bt_a2dp_spk = make_device_port(
            3,
            "BT A2DP Speaker",
            AudioDeviceType::OUT_SPEAKER,
            desc_mod::CONNECTION_BT_A2DP,
            false,
            a2dp_profiles(),
        );
        let bt_ha_out = make_device_port(
            4,
            "BT Hearing Aid Out",
            AudioDeviceType::OUT_HEARING_AID,
            desc_mod::CONNECTION_WIRELESS,
            false,
            Vec::new(),
        );
        let ble_out = make_device_port(
            5,
            "BLE Headset Out",
            AudioDeviceType::OUT_HEADSET,
            desc_mod::CONNECTION_BT_LE,
            false,
            Vec::new(),
        );
        let ble_in = make_device_port(
            6,
            "BLE Headset In",
            AudioDeviceType::IN_HEADSET,
            desc_mod::CONNECTION_BT_LE,
            true,
            Vec::new(),
        );

        let mix_a2dp = make_mix_port(7, "a2dp output", false, Vec::new());
        let mix_ha = make_mix_port(8, "hearing aid output", false, hearing_aid_profiles);
        let mix_le_out = make_mix_port(9, "le audio output", false, Vec::new());
        let mix_le_in = make_mix_port(10, "le audio input", true, Vec::new());

        let ports = vec![
            bt_a2dp_out,
            bt_a2dp_hp,
            bt_a2dp_spk,
            bt_ha_out,
            ble_out,
            ble_in,
            mix_a2dp,
            mix_ha,
            mix_le_out,
            mix_le_in,
        ];
        let routes = vec![
            make_route(&[7], 1),
            make_route(&[7], 2),
            make_route(&[7], 3),
            make_route(&[8], 4),
            make_route(&[9], 5),
            make_route(&[6], 10),
        ];

        Self {
            next_id: 100,
            simulate_device_connections: false,
            ports,
            routes,
            port_configs: Vec::new(),
            patches: Vec::new(),
            connected_sessions: HashMap::new(),
            mix_to_device: HashMap::new(),
            open_streams: HashMap::new(),
            next_av_sync_id: 1,
        }
    }

    fn alloc_id(&mut self) -> i32 {
        let id = self.next_id;
        self.next_id += 1;
        id
    }
}

pub struct ModuleBluetooth {
    state: Arc<Mutex<ModuleState>>,
    bt_ctrl: Arc<BtControlState>,
    bt_a2dp: Strong<dyn IBluetoothA2dp>,
    bt_le: Strong<dyn IBluetoothLe>,
}

impl ModuleBluetooth {
    pub fn new() -> Self {
        let bt_ctrl = Arc::new(BtControlState::default());
        let bt_a2dp = BnBluetoothA2dp::new_binder(
            BluetoothA2dpImpl { ctrl: Arc::clone(&bt_ctrl) },
            BinderFeatures::default(),
        );
        let bt_le = BnBluetoothLe::new_binder(
            BluetoothLeImpl { ctrl: Arc::clone(&bt_ctrl) },
            BinderFeatures::default(),
        );
        Self {
            state: Arc::new(Mutex::new(ModuleState::new())),
            bt_ctrl,
            bt_a2dp,
            bt_le,
        }
    }
}

impl Interface for ModuleBluetooth {}

impl IModule for ModuleBluetooth {
    fn setModuleDebug(&self, debug: &ModuleDebug) -> binder::Result<()> {
        self.state.lock().unwrap().simulate_device_connections = debug.simulateDeviceConnections;
        Ok(())
    }

    fn getTelephony(&self) -> binder::Result<Option<Strong<dyn ITelephony>>> {
        Ok(None)
    }

    fn getBluetooth(&self) -> binder::Result<Option<Strong<dyn IBluetooth>>> {
        Ok(None)
    }

    fn getBluetoothA2dp(&self) -> binder::Result<Option<Strong<dyn IBluetoothA2dp>>> {
        Ok(Some(self.bt_a2dp.clone()))
    }

    fn getBluetoothLe(&self) -> binder::Result<Option<Strong<dyn IBluetoothLe>>> {
        Ok(Some(self.bt_le.clone()))
    }

    fn connectExternalDevice(&self, template: &AudioPort) -> binder::Result<AudioPort> {
        let mut st = self.state.lock().unwrap();
        let template_port = st
            .ports
            .iter()
            .find(|p| p.id == template.id)
            .map(clone_port)
            .ok_or_else(|| Status::new_exception(ExceptionCode::ILLEGAL_ARGUMENT, None))?;

        let AudioPortExt::Device(ref tpl_dev) = template_port.ext else {
            return Err(Status::new_exception(ExceptionCode::ILLEGAL_ARGUMENT, None));
        };

        let sw_session = sw_session_for_device(&tpl_dev.device.r#type);
        let simulate = st.simulate_device_connections;

        let mut connected = clone_port(&template_port);
        connected.id = st.alloc_id();
        if let AudioPortExt::Device(ref req_dev) = template.ext {
            if let AudioPortExt::Device(ref mut conn_dev) = connected.ext {
                conn_dev.device.address = clone_device_address(&req_dev.device.address);
            }
        }

        // Query live SW session PCM config from btaudio_offload_if.so when available.
        let mut pcm = SwPcmConfig::default();
        let has_live_session = if !simulate && sw_session != session_type::UNKNOWN {
            bridge().is_some_and(|b| {
                (b.is_session_ready)(sw_session) != 0
                    && (b.get_pcm_config)(sw_session, &mut pcm) == 0
            })
        } else {
            false
        };

        if has_live_session {
            let pcm_type = bits_to_pcm_type(pcm.bits_per_sample);
            let ch_mask = if pcm.channel_mode == 1 {
                acl_mod::LAYOUT_MONO
            } else {
                acl_mod::LAYOUT_STEREO
            };
            let mut rates = vec![pcm.sample_rate_hz.max(8_000)];
            if pcm.sample_rate_hz == 24_000 {
                rates.push(16_000);
                rates.push(48_000);
            } else if pcm.sample_rate_hz == 8_000 || pcm.sample_rate_hz == 16_000 {
                rates.push(32_000);
                rates.push(48_000);
            }
            connected.profiles = vec![make_pcm_profile(pcm_type, &[ch_mask], &rates)];
        } else if !simulate && sw_session == session_type::UNKNOWN {
            return Err(Status::new_exception(ExceptionCode::ILLEGAL_ARGUMENT, None));
        } else if connected.profiles.is_empty() {
            connected.profiles = default_profiles_for_device(&tpl_dev.device.r#type);
        }

        // Clone routes referencing the template port so audioserver can route to this instance.
        let mut new_routes = Vec::new();
        for r in &st.routes {
            if r.sinkPortId == template_port.id {
                new_routes.push(AudioRoute {
                    sourcePortIds: r.sourcePortIds.clone(),
                    sinkPortId: connected.id,
                    isExclusive: r.isExclusive,
                });
            } else if r.sourcePortIds.contains(&template_port.id) {
                let mut srcs = r.sourcePortIds.clone();
                srcs.push(connected.id);
                new_routes.push(AudioRoute {
                    sourcePortIds: srcs,
                    sinkPortId: r.sinkPortId,
                    isExclusive: r.isExclusive,
                });
            }
        }
        st.routes.extend(new_routes);
        let ret = clone_port(&connected);
        st.ports.push(connected);
        if sw_session != session_type::UNKNOWN {
            st.connected_sessions.insert(ret.id, sw_session);
        }
        info!(
            "connectExternalDevice(template={} -> id={}, sw_session={sw_session}, live={has_live_session})",
            template.id, ret.id
        );
        Ok(ret)
    }

    fn disconnectExternalDevice(&self, port_id: i32) -> binder::Result<()> {
        let mut st = self.state.lock().unwrap();
        let Some(pos) = st.ports.iter().position(|p| p.id == port_id && p.id >= 100) else {
            return Err(Status::new_exception(ExceptionCode::ILLEGAL_ARGUMENT, None));
        };
        st.ports.remove(pos);
        st.connected_sessions.remove(&port_id);
        st.routes.retain(|r| r.sinkPortId != port_id && !r.sourcePortIds.contains(&port_id));
        st.port_configs.retain(|c| c.portId != port_id);
        info!("disconnectExternalDevice(id={port_id})");
        Ok(())
    }

    fn prepareToDisconnectExternalDevice(&self, port_id: i32) -> binder::Result<()> {
        let st = self.state.lock().unwrap();
        if let Some(&sw_session) = st.connected_sessions.get(&port_id) {
            if let Some(b) = bridge() {
                let _ = (b.suspend)(sw_session);
            }
        }
        Ok(())
    }

    fn getAudioPatches(&self) -> binder::Result<Vec<AudioPatch>> {
        Ok(self.state.lock().unwrap().patches.iter().map(clone_patch).collect())
    }

    fn getAudioPort(&self, port_id: i32) -> binder::Result<AudioPort> {
        self.state
            .lock()
            .unwrap()
            .ports
            .iter()
            .find(|p| p.id == port_id)
            .map(clone_port)
            .ok_or_else(|| Status::new_exception(ExceptionCode::ILLEGAL_ARGUMENT, None))
    }

    fn getAudioPortConfigs(&self) -> binder::Result<Vec<AudioPortConfig>> {
        Ok(self.state.lock().unwrap().port_configs.iter().map(clone_port_config).collect())
    }

    fn getAudioPorts(&self) -> binder::Result<Vec<AudioPort>> {
        Ok(self.state.lock().unwrap().ports.iter().map(clone_port).collect())
    }

    fn getAudioRoutes(&self) -> binder::Result<Vec<AudioRoute>> {
        Ok(self.state.lock().unwrap().routes.iter().map(clone_route).collect())
    }

    fn getAudioRoutesForAudioPort(&self, port_id: i32) -> binder::Result<Vec<AudioRoute>> {
        let st = self.state.lock().unwrap();
        if !st.ports.iter().any(|p| p.id == port_id) {
            return Err(Status::new_exception(ExceptionCode::ILLEGAL_ARGUMENT, None));
        }
        Ok(st
            .routes
            .iter()
            .filter(|r| r.sinkPortId == port_id || r.sourcePortIds.contains(&port_id))
            .map(clone_route)
            .collect())
    }

    fn setAudioPortConfig(
        &self,
        requested: &AudioPortConfig,
        suggested: &mut AudioPortConfig,
    ) -> binder::Result<bool> {
        let mut st = self.state.lock().unwrap();
        // Update existing config if id != 0.
        if requested.id != 0 {
            if let Some(existing) = st.port_configs.iter_mut().find(|c| c.id == requested.id) {
                if let Some(sr) = &requested.sampleRate {
                    existing.sampleRate = Some(Int { value: sr.value });
                }
                if let Some(cm) = &requested.channelMask {
                    existing.channelMask = Some(clone_channel(cm));
                }
                if let Some(fmt) = &requested.format {
                    existing.format = Some(clone_format(fmt));
                }
                if let Some(g) = &requested.gain {
                    existing.gain = Some(clone_gain_config(g));
                }
                if !matches!(requested.ext, AudioPortExt::Unspecified(_)) {
                    existing.ext = clone_port_ext(&requested.ext);
                }
                *suggested = clone_port_config(existing);
                return Ok(true);
            }
            return Err(Status::new_exception(ExceptionCode::ILLEGAL_ARGUMENT, None));
        }

        let Some(port) = st.ports.iter().find(|p| p.id == requested.portId).map(clone_port) else {
            return Err(Status::new_exception(ExceptionCode::ILLEGAL_ARGUMENT, None));
        };

        let mut cfg = clone_port_config(requested);
        let mut complete = true;
        if cfg.format.is_none() {
            cfg.format = Some(default_format_for_port(&port));
            complete = false;
        }
        if cfg.channelMask.is_none() {
            cfg.channelMask = Some(default_channel_for_port(&port));
            complete = false;
        }
        if cfg.sampleRate.as_ref().map(|r| r.value <= 0).unwrap_or(true) {
            cfg.sampleRate = Some(Int { value: default_sr_for_port(&port) });
            complete = false;
        }
        if cfg.flags.is_none() {
            cfg.flags = Some(clone_io_flags(&port.flags));
        }
        if cfg.gain.is_none() {
            cfg.gain = Some(AudioGainConfig::default());
        }
        if matches!(cfg.ext, AudioPortExt::Unspecified(_)) {
            cfg.ext = clone_port_ext(&port.ext);
        }

        if !complete {
            *suggested = cfg;
            return Ok(false);
        }

        cfg.id = st.alloc_id();
        *suggested = clone_port_config(&cfg);
        st.port_configs.push(cfg);
        Ok(true)
    }

    fn resetAudioPortConfig(&self, port_config_id: i32) -> binder::Result<()> {
        let mut st = self.state.lock().unwrap();
        let Some(pos) = st.port_configs.iter().position(|c| c.id == port_config_id) else {
            return Err(Status::new_exception(ExceptionCode::ILLEGAL_ARGUMENT, None));
        };
        st.port_configs.remove(pos);
        st.mix_to_device.remove(&port_config_id);
        Ok(())
    }

    fn setAudioPatch(&self, requested: &AudioPatch) -> binder::Result<AudioPatch> {
        let mut st = self.state.lock().unwrap();
        if requested.sourcePortConfigIds.is_empty() || requested.sinkPortConfigIds.is_empty() {
            return Err(Status::new_exception(ExceptionCode::ILLEGAL_ARGUMENT, None));
        }

        let src_cfg = st
            .port_configs
            .iter()
            .find(|c| c.id == requested.sourcePortConfigIds[0])
            .map(clone_port_config)
            .ok_or_else(|| Status::new_exception(ExceptionCode::ILLEGAL_ARGUMENT, None))?;
        let sink_cfg = st
            .port_configs
            .iter()
            .find(|c| c.id == requested.sinkPortConfigIds[0])
            .map(clone_port_config)
            .ok_or_else(|| Status::new_exception(ExceptionCode::ILLEGAL_ARGUMENT, None))?;

        let (mix_cfg_id, dev_port_id, is_input) = match (&src_cfg.ext, &sink_cfg.ext) {
            (AudioPortExt::Mix(_), AudioPortExt::Device(_)) => (src_cfg.id, sink_cfg.portId, false),
            (AudioPortExt::Device(_), AudioPortExt::Mix(_)) => (sink_cfg.id, src_cfg.portId, true),
            _ => return Err(Status::new_exception(ExceptionCode::ILLEGAL_ARGUMENT, None)),
        };

        st.mix_to_device.insert(mix_cfg_id, dev_port_id);
        let sr = src_cfg.sampleRate.as_ref().map(|i| i.value).unwrap_or(48_000).max(8_000);
        let nominal_ms = if is_input { 20 } else { 10 };
        let min_frames = (sr * nominal_ms) / 1000;

        let mut patch = clone_patch(requested);
        if patch.id == 0 {
            patch.id = st.alloc_id();
        } else {
            st.patches.retain(|p| p.id != patch.id);
        }
        patch.minimumStreamBufferSizeFrames = min_frames.max(240);
        patch.latenciesMs = vec![nominal_ms; patch.sinkPortConfigIds.len()];
        let ret = clone_patch(&patch);
        st.patches.push(patch);
        debug!("setAudioPatch(id={}, mix={mix_cfg_id} <-> dev={dev_port_id})", ret.id);
        Ok(ret)
    }

    fn resetAudioPatch(&self, patch_id: i32) -> binder::Result<()> {
        let mut st = self.state.lock().unwrap();
        let Some(pos) = st.patches.iter().position(|p| p.id == patch_id) else {
            return Err(Status::new_exception(ExceptionCode::ILLEGAL_ARGUMENT, None));
        };
        st.patches.remove(pos);
        Ok(())
    }

    fn openOutputStream(
        &self,
        args: &OpenOutputStreamArguments,
    ) -> binder::Result<OpenOutputStreamReturn> {
        let params = self.resolve_stream_params(args.portConfigId, args.bufferSizeFrames, false)?;
        info!(
            "openOutputStream(cfg={}, st={}, sr={}, ch={}, bps={}, frames={})",
            args.portConfigId,
            params.sw_session,
            params.sample_rate_hz,
            params.channels,
            params.bits_per_sample,
            params.buffer_size_frames
        );
        open_output_stream(params, Arc::clone(&self.bt_ctrl), &args.sourceMetadata)
    }

    fn openInputStream(
        &self,
        args: &OpenInputStreamArguments,
    ) -> binder::Result<OpenInputStreamReturn> {
        let params = self.resolve_stream_params(args.portConfigId, args.bufferSizeFrames, true)?;
        info!(
            "openInputStream(cfg={}, st={}, sr={}, ch={}, bps={}, frames={})",
            args.portConfigId,
            params.sw_session,
            params.sample_rate_hz,
            params.channels,
            params.bits_per_sample,
            params.buffer_size_frames
        );
        open_input_stream(params, Arc::clone(&self.bt_ctrl), &args.sinkMetadata)
    }

    fn getSupportedPlaybackRateFactors(&self) -> binder::Result<SupportedPlaybackRateFactors> {
        Err(Status::new_exception(ExceptionCode::UNSUPPORTED_OPERATION, None))
    }

    fn getMasterMute(&self) -> binder::Result<bool> {
        Err(Status::new_exception(ExceptionCode::UNSUPPORTED_OPERATION, None))
    }

    fn setMasterMute(&self, _mute: bool) -> binder::Result<()> {
        Err(Status::new_exception(ExceptionCode::UNSUPPORTED_OPERATION, None))
    }

    fn getMasterVolume(&self) -> binder::Result<f32> {
        Err(Status::new_exception(ExceptionCode::UNSUPPORTED_OPERATION, None))
    }

    fn setMasterVolume(&self, _volume: f32) -> binder::Result<()> {
        Err(Status::new_exception(ExceptionCode::UNSUPPORTED_OPERATION, None))
    }

    fn getMicMute(&self) -> binder::Result<bool> {
        Err(Status::new_exception(ExceptionCode::UNSUPPORTED_OPERATION, None))
    }

    fn setMicMute(&self, _mute: bool) -> binder::Result<()> {
        Err(Status::new_exception(ExceptionCode::UNSUPPORTED_OPERATION, None))
    }

    fn getMicrophones(&self) -> binder::Result<Vec<MicrophoneInfo>> {
        Err(Status::new_exception(ExceptionCode::UNSUPPORTED_OPERATION, None))
    }

    fn updateAudioMode(&self, _mode: AudioMode) -> binder::Result<()> {
        Ok(())
    }

    fn updateScreenRotation(&self, _rotation: ScreenRotation) -> binder::Result<()> {
        Ok(())
    }

    fn updateScreenState(&self, _is_turned_on: bool) -> binder::Result<()> {
        Ok(())
    }

    fn getSoundDose(&self) -> binder::Result<Option<Strong<dyn ISoundDose>>> {
        Ok(None)
    }

    fn generateHwAvSyncId(&self) -> binder::Result<i32> {
        let mut st = self.state.lock().unwrap();
        let id = st.next_av_sync_id;
        st.next_av_sync_id += 1;
        Ok(id)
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

    fn addDeviceEffect(&self, _port_config_id: i32, _effect: &Strong<dyn IEffect>) -> binder::Result<()> {
        Err(Status::new_exception(ExceptionCode::UNSUPPORTED_OPERATION, None))
    }

    fn removeDeviceEffect(
        &self,
        _port_config_id: i32,
        _effect: &Strong<dyn IEffect>,
    ) -> binder::Result<()> {
        Err(Status::new_exception(ExceptionCode::UNSUPPORTED_OPERATION, None))
    }

    fn getMmapPolicyInfos(
        &self,
        _mmap_policy_type: AudioMMapPolicyType,
    ) -> binder::Result<Vec<AudioMMapPolicyInfo>> {
        Ok(Vec::new())
    }

    fn supportsVariableLatency(&self) -> binder::Result<bool> {
        Ok(true)
    }

    fn getAAudioMixerBurstCount(&self) -> binder::Result<i32> {
        Ok(imodule_mod::DEFAULT_AAUDIO_MIXER_BURST_COUNT)
    }

    fn getAAudioHardwareBurstMinUsec(&self) -> binder::Result<i32> {
        Ok(imodule_mod::DEFAULT_AAUDIO_HARDWARE_BURST_MIN_DURATION_US)
    }
}

impl ModuleBluetooth {
    fn resolve_stream_params(
        &self,
        port_config_id: i32,
        req_buffer_frames: i64,
        is_input: bool,
    ) -> binder::Result<StreamParams> {
        let mut st = self.state.lock().unwrap();
        let cfg = st
            .port_configs
            .iter()
            .find(|c| c.id == port_config_id)
            .map(clone_port_config)
            .ok_or_else(|| Status::new_exception(ExceptionCode::ILLEGAL_ARGUMENT, None))?;

        let sr = cfg.sampleRate.as_ref().map(|i| i.value).unwrap_or(48_000).max(8_000) as u32;
        let channels = channel_count_from_layout(cfg.channelMask.as_ref());
        let bits = bits_from_format(cfg.format.as_ref());
        let frame_size_bytes = (channels * (bits / 8)).max(2);
        let default_frames = (sr * if is_input { 20 } else { 10 }) / 1000;
        let buf_frames = if req_buffer_frames > 0 {
            req_buffer_frames as usize
        } else {
            default_frames as usize
        };

        let sw_session = st
            .mix_to_device
            .get(&port_config_id)
            .and_then(|dev_id| st.connected_sessions.get(dev_id))
            .copied()
            .unwrap_or_else(|| infer_session_from_mix_port(cfg.portId, is_input));

        *st.open_streams.entry(port_config_id).or_insert(0) += 1;

        Ok(StreamParams {
            port_config_id,
            sw_session,
            is_input,
            sample_rate_hz: sr,
            channels,
            bits_per_sample: bits,
            frame_size_bytes,
            buffer_size_frames: buf_frames.max(240),
            nominal_latency_ms: if is_input { 20 } else { 10 },
        })
    }
}

fn infer_session_from_mix_port(mix_port_id: i32, is_input: bool) -> u32 {
    match mix_port_id {
        7 => session_type::A2DP_SW_ENC,
        8 => session_type::HEARING_AID_SW_ENC,
        9 => session_type::LE_AUDIO_SW_ENC,
        10 => session_type::LE_AUDIO_SW_DEC,
        _ => {
            if is_input {
                session_type::LE_AUDIO_SW_DEC
            } else {
                session_type::A2DP_SW_ENC
            }
        }
    }
}

fn sw_session_for_device(desc: &AudioDeviceDescription) -> u32 {
    match desc.connection.as_str() {
        desc_mod::CONNECTION_BT_A2DP => session_type::A2DP_SW_ENC,
        desc_mod::CONNECTION_BT_LE => {
            if desc.r#type == AudioDeviceType::IN_HEADSET {
                session_type::LE_AUDIO_SW_DEC
            } else {
                session_type::LE_AUDIO_SW_ENC
            }
        }
        desc_mod::CONNECTION_WIRELESS if desc.r#type == AudioDeviceType::OUT_HEARING_AID => {
            session_type::HEARING_AID_SW_ENC
        }
        _ => {
            warn!("Unsupported BT device connection={:?} type={:?}", desc.connection, desc.r#type);
            session_type::UNKNOWN
        }
    }
}

fn default_profiles_for_device(desc: &AudioDeviceDescription) -> Vec<AudioProfile> {
    match desc.connection.as_str() {
        desc_mod::CONNECTION_WIRELESS => vec![make_pcm_profile(
            PcmType::INT_16_BIT,
            &[acl_mod::LAYOUT_STEREO],
            &[16_000, 24_000],
        )],
        desc_mod::CONNECTION_BT_LE => vec![make_pcm_profile(
            PcmType::INT_16_BIT,
            &[acl_mod::LAYOUT_STEREO, acl_mod::LAYOUT_MONO],
            &[16_000, 24_000, 32_000, 44_100, 48_000],
        )],
        _ => vec![make_pcm_profile(
            PcmType::INT_16_BIT,
            &[acl_mod::LAYOUT_STEREO],
            &[44_100, 48_000, 88_200, 96_000],
        )],
    }
}

fn bits_to_pcm_type(bits: i8) -> PcmType {
    match bits {
        8 => PcmType::UINT_8_BIT,
        24 => PcmType::INT_24_BIT,
        32 => PcmType::INT_32_BIT,
        _ => PcmType::INT_16_BIT,
    }
}

fn bits_from_format(fmt: Option<&AudioFormatDescription>) -> u32 {
    match fmt.map(|f| f.pcm) {
        Some(PcmType::UINT_8_BIT) => 8,
        Some(PcmType::INT_24_BIT) => 24,
        Some(PcmType::INT_32_BIT | PcmType::FLOAT_32_BIT | PcmType::FIXED_Q_8_24) => 32,
        _ => 16,
    }
}

fn channel_count_from_layout(layout: Option<&AudioChannelLayout>) -> u32 {
    match layout {
        Some(AudioChannelLayout::LayoutMask(mask)) => (*mask as u32).count_ones().clamp(1, 2),
        Some(AudioChannelLayout::IndexMask(mask)) => (*mask as u32).count_ones().clamp(1, 2),
        _ => 2,
    }
}

fn default_format_for_port(port: &AudioPort) -> AudioFormatDescription {
    port.profiles.first().map(|p| clone_format(&p.format)).unwrap_or(AudioFormatDescription {
        r#type: AudioFormatType::PCM,
        pcm: PcmType::INT_16_BIT,
        encoding: String::new(),
    })
}

fn default_channel_for_port(port: &AudioPort) -> AudioChannelLayout {
    port.profiles
        .first()
        .and_then(|p| p.channelMasks.first())
        .map(clone_channel)
        .unwrap_or(AudioChannelLayout::LayoutMask(acl_mod::LAYOUT_STEREO))
}

fn default_sr_for_port(port: &AudioPort) -> i32 {
    port.profiles.first().and_then(|p| p.sampleRates.first().copied()).unwrap_or(48_000)
}

fn make_pcm_profile(pcm: PcmType, layouts: &[i32], sample_rates: &[i32]) -> AudioProfile {
    AudioProfile {
        name: String::new(),
        format: AudioFormatDescription {
            r#type: AudioFormatType::PCM,
            pcm,
            encoding: String::new(),
        },
        channelMasks: layouts.iter().map(|&m| AudioChannelLayout::LayoutMask(m)).collect(),
        sampleRates: sample_rates.to_vec(),
        ..Default::default()
    }
}

fn make_device_port(
    id: i32,
    name: &str,
    dev_type: AudioDeviceType,
    connection: &str,
    is_input: bool,
    profiles: Vec<AudioProfile>,
) -> AudioPort {
    let mut dev_ext = AudioPortDeviceExt::default();
    dev_ext.device.r#type.r#type = dev_type;
    dev_ext.device.r#type.connection = connection.to_string();
    AudioPort {
        id,
        name: name.to_string(),
        profiles,
        flags: if is_input { AudioIoFlags::Input(0) } else { AudioIoFlags::Output(0) },
        extraAudioDescriptors: Vec::new(),
        gains: Vec::new(),
        ext: AudioPortExt::Device(dev_ext),
    }
}

fn make_mix_port(id: i32, name: &str, is_input: bool, profiles: Vec<AudioProfile>) -> AudioPort {
    let mix_ext = AudioPortMixExt {
        maxOpenStreamCount: 1,
        maxActiveStreamCount: 1,
        ..Default::default()
    };
    AudioPort {
        id,
        name: name.to_string(),
        profiles,
        flags: if is_input { AudioIoFlags::Input(0) } else { AudioIoFlags::Output(0) },
        extraAudioDescriptors: Vec::new(),
        gains: Vec::new(),
        ext: AudioPortExt::Mix(mix_ext),
    }
}

fn make_route(srcs: &[i32], sink: i32) -> AudioRoute {
    AudioRoute {
        sourcePortIds: srcs.to_vec(),
        sinkPortId: sink,
        isExclusive: false,
    }
}

// Explicit zero-serialization clone helpers for VINTF AIDL parcelables that do not derive `Clone`.

fn clone_channel(c: &AudioChannelLayout) -> AudioChannelLayout {
    match c {
        AudioChannelLayout::None(v) => AudioChannelLayout::None(*v),
        AudioChannelLayout::Invalid(v) => AudioChannelLayout::Invalid(*v),
        AudioChannelLayout::IndexMask(v) => AudioChannelLayout::IndexMask(*v),
        AudioChannelLayout::LayoutMask(v) => AudioChannelLayout::LayoutMask(*v),
        AudioChannelLayout::VoiceMask(v) => AudioChannelLayout::VoiceMask(*v),
    }
}

fn clone_format(f: &AudioFormatDescription) -> AudioFormatDescription {
    AudioFormatDescription { r#type: f.r#type, pcm: f.pcm, encoding: f.encoding.clone() }
}

fn clone_io_flags(f: &AudioIoFlags) -> AudioIoFlags {
    match f {
        AudioIoFlags::Input(v) => AudioIoFlags::Input(*v),
        AudioIoFlags::Output(v) => AudioIoFlags::Output(*v),
    }
}

fn clone_device_address(a: &AudioDeviceAddress) -> AudioDeviceAddress {
    match a {
        AudioDeviceAddress::Id(s) => AudioDeviceAddress::Id(s.clone()),
        AudioDeviceAddress::Mac(v) => AudioDeviceAddress::Mac(v.clone()),
        AudioDeviceAddress::Ipv4(v) => AudioDeviceAddress::Ipv4(v.clone()),
        AudioDeviceAddress::Ipv6(v) => AudioDeviceAddress::Ipv6(v.clone()),
        AudioDeviceAddress::Alsa(v) => AudioDeviceAddress::Alsa(v.clone()),
    }
}

fn clone_device_ext(d: &AudioPortDeviceExt) -> AudioPortDeviceExt {
    AudioPortDeviceExt {
        device: AudioDevice {
            r#type: AudioDeviceDescription {
                r#type: d.device.r#type.r#type,
                connection: d.device.r#type.connection.clone(),
            },
            address: clone_device_address(&d.device.address),
        },
        flags: d.flags,
        encodedFormats: d.encodedFormats.iter().map(clone_format).collect(),
        encapsulationModes: d.encapsulationModes,
        encapsulationMetadataTypes: d.encapsulationMetadataTypes,
    }
}

fn clone_mix_usecase(u: &AudioPortMixExtUseCase) -> AudioPortMixExtUseCase {
    match u {
        AudioPortMixExtUseCase::Unspecified(v) => AudioPortMixExtUseCase::Unspecified(*v),
        AudioPortMixExtUseCase::Stream(v) => AudioPortMixExtUseCase::Stream(*v),
        AudioPortMixExtUseCase::Source(v) => AudioPortMixExtUseCase::Source(*v),
    }
}

fn clone_port_ext(e: &AudioPortExt) -> AudioPortExt {
    match e {
        AudioPortExt::Unspecified(v) => AudioPortExt::Unspecified(*v),
        AudioPortExt::Device(d) => AudioPortExt::Device(clone_device_ext(d)),
        AudioPortExt::Mix(m) => AudioPortExt::Mix(AudioPortMixExt {
            handle: m.handle,
            usecase: clone_mix_usecase(&m.usecase),
            maxOpenStreamCount: m.maxOpenStreamCount,
            maxActiveStreamCount: m.maxActiveStreamCount,
            recommendedMuteDurationMs: m.recommendedMuteDurationMs,
        }),
        AudioPortExt::Session(s) => AudioPortExt::Session(*s),
    }
}

fn clone_profile(p: &AudioProfile) -> AudioProfile {
    AudioProfile {
        name: p.name.clone(),
        format: clone_format(&p.format),
        channelMasks: p.channelMasks.iter().map(clone_channel).collect(),
        sampleRates: p.sampleRates.clone(),
        encapsulationType: p.encapsulationType,
    }
}

fn clone_gain(g: &AudioGain) -> AudioGain {
    AudioGain {
        mode: g.mode,
        channelMask: clone_channel(&g.channelMask),
        minValue: g.minValue,
        maxValue: g.maxValue,
        defaultValue: g.defaultValue,
        stepValue: g.stepValue,
        minRampMs: g.minRampMs,
        maxRampMs: g.maxRampMs,
        useForVolume: g.useForVolume,
    }
}

fn clone_gain_config(g: &AudioGainConfig) -> AudioGainConfig {
    AudioGainConfig {
        index: g.index,
        mode: g.mode,
        channelMask: clone_channel(&g.channelMask),
        values: g.values.clone(),
        rampDurationMs: g.rampDurationMs,
    }
}

fn clone_extra_desc(d: &ExtraAudioDescriptor) -> ExtraAudioDescriptor {
    ExtraAudioDescriptor {
        standard: d.standard,
        audioDescriptor: d.audioDescriptor.clone(),
        encapsulationType: d.encapsulationType,
    }
}

fn clone_port(p: &AudioPort) -> AudioPort {
    AudioPort {
        id: p.id,
        name: p.name.clone(),
        profiles: p.profiles.iter().map(clone_profile).collect(),
        flags: clone_io_flags(&p.flags),
        extraAudioDescriptors: p.extraAudioDescriptors.iter().map(clone_extra_desc).collect(),
        gains: p.gains.iter().map(clone_gain).collect(),
        ext: clone_port_ext(&p.ext),
    }
}

fn clone_port_config(c: &AudioPortConfig) -> AudioPortConfig {
    AudioPortConfig {
        id: c.id,
        portId: c.portId,
        sampleRate: c.sampleRate.as_ref().map(|i| Int { value: i.value }),
        channelMask: c.channelMask.as_ref().map(clone_channel),
        format: c.format.as_ref().map(clone_format),
        gain: c.gain.as_ref().map(clone_gain_config),
        flags: c.flags.as_ref().map(clone_io_flags),
        ext: clone_port_ext(&c.ext),
    }
}

fn clone_patch(p: &AudioPatch) -> AudioPatch {
    AudioPatch {
        id: p.id,
        sourcePortConfigIds: p.sourcePortConfigIds.clone(),
        sinkPortConfigIds: p.sinkPortConfigIds.clone(),
        minimumStreamBufferSizeFrames: p.minimumStreamBufferSizeFrames,
        latenciesMs: p.latenciesMs.clone(),
    }
}

fn clone_route(r: &AudioRoute) -> AudioRoute {
    AudioRoute {
        sourcePortIds: r.sourcePortIds.clone(),
        sinkPortId: r.sinkPortId,
        isExclusive: r.isExclusive,
    }
}
