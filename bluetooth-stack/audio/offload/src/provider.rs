// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Pure-Rust AIDL V6 `IBluetoothAudioProviderFactory` & `IBluetoothAudioProvider` implementation.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

static NEXT_PROVIDER_ID: AtomicU64 = AtomicU64::new(1);

use android_hardware_bluetooth_audio::aidl::android::hardware::bluetooth::audio::{
    A2dpConfiguration::A2dpConfiguration,
    A2dpConfigurationHint::A2dpConfigurationHint,
    A2dpRemoteCapabilities::A2dpRemoteCapabilities,
    A2dpStatus::A2dpStatus,
    AudioCapabilities::AudioCapabilities,
    AudioConfiguration::AudioConfiguration,
    AudioContext::AudioContext,
    BluetoothAudioStatus::BluetoothAudioStatus,
    CodecId::CodecId,
    CodecParameters::CodecParameters,
    IBluetoothAudioPort::IBluetoothAudioPort,
    IBluetoothAudioProvider::{
        AseState::AseState,
        BnBluetoothAudioProvider,
        IBluetoothAudioProvider,
        LeAudioAseCodecConfiguredResponse::LeAudioAseCodecConfiguredResponse,
        LeAudioAseConfigurationSetting::LeAudioAseConfigurationSetting,
        LeAudioAseQosConfigurationPair::LeAudioAseQosConfigurationPair,
        LeAudioAseQosConfigurationRequirement::LeAudioAseQosConfigurationRequirement,
        LeAudioBroadcastConfigurationRequirement::LeAudioBroadcastConfigurationRequirement,
        LeAudioBroadcastConfigurationSetting::LeAudioBroadcastConfigurationSetting,
        LeAudioConfigurationRequirement::LeAudioConfigurationRequirement,
        LeAudioDataPathConfiguration::LeAudioDataPathConfiguration,
        LeAudioDataPathConfigurationPair::LeAudioDataPathConfigurationPair,
        LeAudioDeviceCapabilities::LeAudioDeviceCapabilities,
        StreamConfig::StreamConfig,
    },
    IBluetoothAudioProviderFactory::{
        IBluetoothAudioProviderFactory,
        ProviderInfo::ProviderInfo,
    },
    LatencyMode::LatencyMode,
    LeAudioAseConfiguration::LeAudioAseConfiguration,
    LeAudioBroadcastConfiguration::BroadcastStreamMap::BroadcastStreamMap,
    MetadataLtv::MetadataLtv,
    SessionType::SessionType,
};
use android_hardware_common_fmq::aidl::android::hardware::common::fmq::{
    MQDescriptor::MQDescriptor,
    SynchronizedReadWrite::SynchronizedReadWrite,
};
use binder::{BinderFeatures, Interface, Strong};
use log::{debug, info};

use crate::{SessionRegistry, capabilities, session_type_to_u32};

pub struct BluetoothAudioProviderFactory {
    registry: Arc<SessionRegistry>,
}

impl BluetoothAudioProviderFactory {
    pub fn new(registry: Arc<SessionRegistry>) -> Self {
        Self { registry }
    }
}

impl Interface for BluetoothAudioProviderFactory {}

impl IBluetoothAudioProviderFactory for BluetoothAudioProviderFactory {
    fn getProviderCapabilities(
        &self,
        session_type: SessionType,
    ) -> binder::Result<Vec<AudioCapabilities>> {
        debug!("getProviderCapabilities({session_type:?})");
        Ok(capabilities::provider_capabilities(session_type))
    }

    fn openProvider(
        &self,
        session_type: SessionType,
    ) -> binder::Result<Strong<dyn IBluetoothAudioProvider>> {
        if session_type == SessionType::UNKNOWN {
            return Err(binder::Status::new_exception(
                binder::ExceptionCode::ILLEGAL_ARGUMENT,
                None,
            ));
        }
        info!("openProvider({session_type:?})");
        let provider = BluetoothAudioProvider {
            provider_id: NEXT_PROVIDER_ID.fetch_add(1, Ordering::Relaxed),
            session_type,
            registry: Arc::clone(&self.registry),
        };
        Ok(BnBluetoothAudioProvider::new_binder(provider, BinderFeatures::default()))
    }

    fn getProviderInfo(
        &self,
        session_type: SessionType,
    ) -> binder::Result<Option<ProviderInfo>> {
        debug!("getProviderInfo({session_type:?})");
        capabilities::provider_info(session_type)
    }
}

pub struct BluetoothAudioProvider {
    provider_id: u64,
    session_type: SessionType,
    registry: Arc<SessionRegistry>,
}

impl Interface for BluetoothAudioProvider {}

impl Drop for BluetoothAudioProvider {
    fn drop(&mut self) {
        self.registry
            .end_session_if_owner(session_type_to_u32(self.session_type), self.provider_id);
    }
}

impl IBluetoothAudioProvider for BluetoothAudioProvider {
    fn startSession(
        &self,
        host_if: &Strong<dyn IBluetoothAudioPort>,
        audio_config: &AudioConfiguration,
        supported_latency_modes: &[LatencyMode],
    ) -> binder::Result<MQDescriptor<i8, SynchronizedReadWrite>> {
        let st = session_type_to_u32(self.session_type);
        self.registry.start_session(
            st,
            self.provider_id,
            host_if.clone(),
            audio_config,
            supported_latency_modes.to_vec(),
        )
    }

    fn endSession(&self) -> binder::Result<()> {
        self.registry
            .end_session_if_owner(session_type_to_u32(self.session_type), self.provider_id);
        Ok(())
    }

    fn streamStarted(&self, status: BluetoothAudioStatus) -> binder::Result<()> {
        self.registry.on_stream_started(session_type_to_u32(self.session_type), status.0);
        Ok(())
    }

    fn streamSuspended(&self, status: BluetoothAudioStatus) -> binder::Result<()> {
        self.registry.on_stream_suspended(session_type_to_u32(self.session_type), status.0);
        Ok(())
    }

    fn updateAudioConfiguration(&self, audio_config: &AudioConfiguration) -> binder::Result<()> {
        self.registry
            .update_audio_config(session_type_to_u32(self.session_type), audio_config);
        Ok(())
    }

    fn setLowLatencyModeAllowed(&self, allowed: bool) -> binder::Result<()> {
        self.registry
            .set_low_latency_allowed(session_type_to_u32(self.session_type), allowed);
        Ok(())
    }

    fn parseA2dpConfiguration(
        &self,
        _codec_id: &CodecId,
        _configuration: &[u8],
        _codec_parameters: &mut CodecParameters,
    ) -> binder::Result<A2dpStatus> {
        Err(binder::StatusCode::UNKNOWN_TRANSACTION.into())
    }

    fn getA2dpConfiguration(
        &self,
        _remote_a2dp_capabilities: &[A2dpRemoteCapabilities],
        _hint: &A2dpConfigurationHint,
    ) -> binder::Result<Option<A2dpConfiguration>> {
        Err(binder::StatusCode::UNKNOWN_TRANSACTION.into())
    }

    fn setCodecPriority(&self, codec_id: &CodecId, priority: i32) -> binder::Result<()> {
        debug!("setCodecPriority({:?}, codec={codec_id:?}, prio={priority})", self.session_type);
        Ok(())
    }

    fn getLeAudioAseConfiguration(
        &self,
        remote_sink_audio_capabilities: Option<&[Option<LeAudioDeviceCapabilities>]>,
        remote_source_audio_capabilities: Option<&[Option<LeAudioDeviceCapabilities>]>,
        requirements: &[LeAudioConfigurationRequirement],
    ) -> binder::Result<Vec<LeAudioAseConfigurationSetting>> {
        Ok(capabilities::select_le_audio_ase_configurations(
            remote_sink_audio_capabilities,
            remote_source_audio_capabilities,
            requirements,
        ))
    }

    fn getLeAudioAseQosConfiguration(
        &self,
        qos_requirement: &LeAudioAseQosConfigurationRequirement,
    ) -> binder::Result<LeAudioAseQosConfigurationPair> {
        Ok(capabilities::select_le_audio_qos(qos_requirement))
    }

    fn getLeAudioAseDatapathConfiguration(
        &self,
        sink_config: Option<&StreamConfig>,
        source_config: Option<&StreamConfig>,
    ) -> binder::Result<LeAudioDataPathConfigurationPair> {
        Ok(capabilities::select_le_audio_datapath(sink_config, source_config))
    }

    fn onSinkAseMetadataChanged(
        &self,
        state: AseState,
        cig_id: i32,
        cis_id: i32,
        _metadata: Option<&[Option<MetadataLtv>]>,
    ) -> binder::Result<()> {
        debug!("onSinkAseMetadataChanged(state={state:?}, cig={cig_id}, cis={cis_id})");
        Ok(())
    }

    fn onSourceAseMetadataChanged(
        &self,
        state: AseState,
        cig_id: i32,
        cis_id: i32,
        _metadata: Option<&[Option<MetadataLtv>]>,
    ) -> binder::Result<()> {
        debug!("onSourceAseMetadataChanged(state={state:?}, cig={cig_id}, cis={cis_id})");
        Ok(())
    }

    fn getLeAudioBroadcastConfiguration(
        &self,
        _remote_sink_audio_capabilities: Option<&[Option<LeAudioDeviceCapabilities>]>,
        requirement: &LeAudioBroadcastConfigurationRequirement,
    ) -> binder::Result<LeAudioBroadcastConfigurationSetting> {
        Ok(capabilities::select_le_audio_broadcast_config(requirement))
    }

    fn getLeAudioBroadcastDatapathConfiguration(
        &self,
        audio_context: &AudioContext,
        stream_map: &[BroadcastStreamMap],
    ) -> binder::Result<LeAudioDataPathConfiguration> {
        Ok(capabilities::select_le_audio_broadcast_datapath(audio_context, stream_map))
    }

    fn getLeAudioAseCodecConfiguredParameters(
        &self,
        _sink_ase_configuration: Option<&[Option<LeAudioAseConfiguration>]>,
        _source_ase_configuration: Option<&[Option<LeAudioAseConfiguration>]>,
    ) -> binder::Result<Option<LeAudioAseCodecConfiguredResponse>> {
        Ok(None)
    }
}
