// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! V6 Bluetooth Audio capabilities, ProviderInfo (A2DP/HFP/LE Audio), and built-in
//! LE Audio LC3 ASE/QoS/Datapath configuration matching for `onyx` (SM8735).

use android_hardware_bluetooth_audio::aidl::android::hardware::bluetooth::audio::{
    AacCapabilities::AacCapabilities,
    AacObjectType::AacObjectType,
    AptxAdaptiveCapabilities::AptxAdaptiveCapabilities,
    AptxAdaptiveChannelMode::AptxAdaptiveChannelMode,
    AptxAdaptiveInputMode::AptxAdaptiveInputMode,
    AptxAdaptiveTimeToPlay::AptxAdaptiveTimeToPlay,
    AptxCapabilities::AptxCapabilities,
    AptxMode::AptxMode,
    AptxSinkBuffering::AptxSinkBuffering,
    AudioCapabilities::AudioCapabilities,
    AudioContext::{self as audio_ctx_mod, AudioContext},
    AudioLocation::AudioLocation,
    BroadcastCapability::{BroadcastCapability, LeAudioCodecCapabilities::LeAudioCodecCapabilities as BroadcastCodecCaps},
    ChannelMode::ChannelMode,
    CodecCapabilities::{Capabilities::Capabilities as CodecSpecificCaps, CodecCapabilities},
    CodecId::{CodecId, Core::Core as CoreCodecId},
    CodecInfo::{CodecInfo, Hfp::Hfp as CodecInfoHfp, LeAudio::LeAudio as CodecInfoLeAudio, Transport::Transport as CodecInfoTransport},
    CodecSpecificCapabilitiesLtv::{
        CodecSpecificCapabilitiesLtv,
        SupportedAudioChannelCounts as sup_ch_mod,
        SupportedFrameDurations as sup_fd_mod,
        SupportedSamplingFrequencies as sup_sr_mod,
    },
    CodecSpecificConfigurationLtv::{
        AudioChannelAllocation::{self as alloc_mod, AudioChannelAllocation},
        CodecFrameBlocksPerSDU::CodecFrameBlocksPerSDU,
        CodecSpecificConfigurationLtv,
        FrameDuration::FrameDuration,
        OctetsPerCodecFrame::OctetsPerCodecFrame,
        SamplingFrequency::SamplingFrequency,
    },
    ConfigurationFlags::ConfigurationFlags,
    IBluetoothAudioProvider::{
        Framing::Framing,
        LeAudioAseConfigurationSetting::{
            AseDirectionConfiguration::AseDirectionConfiguration,
            LeAudioAseConfigurationSetting,
        },
        LeAudioAseQosConfiguration::LeAudioAseQosConfiguration,
        LeAudioAseQosConfigurationPair::LeAudioAseQosConfigurationPair,
        LeAudioAseQosConfigurationRequirement::LeAudioAseQosConfigurationRequirement,
        LeAudioBroadcastConfigurationRequirement::LeAudioBroadcastConfigurationRequirement,
        LeAudioBroadcastConfigurationSetting::LeAudioBroadcastConfigurationSetting,
        LeAudioBroadcastSubgroupConfiguration::LeAudioBroadcastSubgroupConfiguration,
        LeAudioConfigurationRequirement::LeAudioConfigurationRequirement,
        LeAudioDataPathConfiguration::{
            DataPathConfiguration::DataPathConfiguration,
            IsoDataPathConfiguration::IsoDataPathConfiguration,
            LeAudioDataPathConfiguration,
        },
        LeAudioDataPathConfigurationPair::LeAudioDataPathConfigurationPair,
        LeAudioDeviceCapabilities::LeAudioDeviceCapabilities,
        LeAudioSubgroupBisConfiguration::LeAudioSubgroupBisConfiguration,
        Packing::Packing,
        StreamConfig::StreamConfig,
    },
    IBluetoothAudioProviderFactory::ProviderInfo::ProviderInfo,
    Lc3Capabilities::Lc3Capabilities,
    LdacCapabilities::LdacCapabilities,
    LdacChannelMode::LdacChannelMode,
    LdacQualityIndex::LdacQualityIndex,
    LeAudioAseConfiguration::{LeAudioAseConfiguration, TargetLatency::TargetLatency},
    LeAudioBisConfiguration::LeAudioBisConfiguration,
    LeAudioBroadcastConfiguration::BroadcastStreamMap::BroadcastStreamMap,
    LeAudioCodecCapabilitiesSetting::LeAudioCodecCapabilitiesSetting,
    OpusCapabilities::OpusCapabilities,
    PcmCapabilities::PcmCapabilities,
    Phy::Phy,
    SbcAllocMethod::SbcAllocMethod,
    SbcCapabilities::SbcCapabilities,
    SbcChannelMode::SbcChannelMode,
    SessionType::SessionType,
    UnicastCapability::{LeAudioCodecCapabilities::LeAudioCodecCapabilities as UnicastCodecCaps, UnicastCapability},
    CodecType::CodecType,
};
use yasvara_bt_audio_core::hfp_xml::{DEFAULT_HFP_XML_PATH, HfpCoreCodec, load_hfp_capabilities};

/// Platform ADSP ISO offload data path ID (`kIsoDataPathPlatformDefault`).
const ISO_DATA_PATH_PLATFORM_DEFAULT: i32 = 1;

/// Build V6 `getProviderCapabilities(session_type)`.
pub fn provider_capabilities(session_type: SessionType) -> Vec<AudioCapabilities> {
    match session_type {
        SessionType::A2DP_HARDWARE_OFFLOAD_ENCODING_DATAPATH
        | SessionType::A2DP_HARDWARE_OFFLOAD_DECODING_DATAPATH => a2dp_offload_capabilities(),
        SessionType::LE_AUDIO_HARDWARE_OFFLOAD_ENCODING_DATAPATH
        | SessionType::LE_AUDIO_HARDWARE_OFFLOAD_DECODING_DATAPATH
        | SessionType::LE_AUDIO_BROADCAST_HARDWARE_OFFLOAD_ENCODING_DATAPATH
        | SessionType::LE_AUDIO_BROADCAST_HARDWARE_OFFLOAD_DECODING_DATAPATH
        | SessionType::LE_AUDIO_PERIPHERAL_OFFLOAD_ENCODING_DATAPATH
        | SessionType::LE_AUDIO_PERIPHERAL_OFFLOAD_DECODING_DATAPATH => {
            le_audio_offload_capabilities()
        }
        SessionType::A2DP_SOFTWARE_ENCODING_DATAPATH
        | SessionType::A2DP_SOFTWARE_DECODING_DATAPATH
        | SessionType::HEARING_AID_SOFTWARE_ENCODING_DATAPATH
        | SessionType::LE_AUDIO_SOFTWARE_ENCODING_DATAPATH
        | SessionType::LE_AUDIO_SOFTWARE_DECODING_DATAPATH
        | SessionType::LE_AUDIO_BROADCAST_SOFTWARE_ENCODING_DATAPATH
        | SessionType::LE_AUDIO_BROADCAST_SOFTWARE_DECODING_DATAPATH
        | SessionType::HFP_SOFTWARE_ENCODING_DATAPATH
        | SessionType::HFP_SOFTWARE_DECODING_DATAPATH => sw_pcm_capabilities(session_type),
        _ => Vec::new(),
    }
}

/// Build V6 `getProviderInfo(session_type)`.
pub fn provider_info(session_type: SessionType) -> binder::Result<Option<ProviderInfo>> {
    match session_type {
        SessionType::A2DP_HARDWARE_OFFLOAD_ENCODING_DATAPATH => {
            let ext_enabled = rustutils::android::system_properties::read_bool(
                "persist.bluetooth.a2dp_codec_extensibility",
                false,
            )
            .unwrap_or(false);
            if !ext_enabled {
                // Exact match to AOSP & QTI: signals com.android.bt to use V1 CodecConfiguration.
                return Err(binder::StatusCode::UNKNOWN_TRANSACTION.into());
            }
            Ok(None)
        }
        SessionType::HFP_HARDWARE_OFFLOAD_DATAPATH => {
            let entries = load_hfp_capabilities(DEFAULT_HFP_XML_PATH);
            let codec_infos = entries
                .into_iter()
                .map(|e| {
                    let core_id = match e.codec {
                        HfpCoreCodec::Cvsd => CoreCodecId::CVSD,
                        HfpCoreCodec::Msbc => CoreCodecId::MSBC,
                        HfpCoreCodec::Lc3 => CoreCodecId::LC3,
                    };
                    CodecInfo {
                        id: CodecId::Core(core_id),
                        name: e.name,
                        transport: CodecInfoTransport::Hfp(CodecInfoHfp {
                            inputDataPath: e.input_data_path,
                            outputDataPath: e.output_data_path,
                            useControllerCodec: e.use_controller_codec,
                        }),
                    }
                })
                .collect();
            Ok(Some(ProviderInfo {
                name: "HFP_HARDWARE_OFFLOAD_PROVIDER".to_string(),
                codecInfos: codec_infos,
                supportsMultidirectionalCapabilities: false,
            }))
        }
        SessionType::LE_AUDIO_HARDWARE_OFFLOAD_ENCODING_DATAPATH
        | SessionType::LE_AUDIO_HARDWARE_OFFLOAD_DECODING_DATAPATH
        | SessionType::LE_AUDIO_BROADCAST_HARDWARE_OFFLOAD_ENCODING_DATAPATH
        | SessionType::LE_AUDIO_BROADCAST_HARDWARE_OFFLOAD_DECODING_DATAPATH => {
            let lc3_info = CodecInfo {
                id: CodecId::Core(CoreCodecId::LC3),
                name: "LC3".to_string(),
                transport: CodecInfoTransport::LeAudio(CodecInfoLeAudio {
                    channelMode: vec![ChannelMode::MONO, ChannelMode::STEREO],
                    samplingFrequencyHz: vec![8000, 16000, 24000, 32000, 48000],
                    frameDurationUs: vec![7500, 10000],
                    bitdepth: vec![16, 24],
                    flags: None,
                }),
            };
            Ok(Some(ProviderInfo {
                name: "LE_AUDIO_OFFLOAD_HARDWARE_OFFLOAD_PROVIDER".to_string(),
                codecInfos: vec![lc3_info],
                supportsMultidirectionalCapabilities: true,
            }))
        }
        _ => Ok(None),
    }
}

fn sw_pcm_capabilities(session_type: SessionType) -> Vec<AudioCapabilities> {
    let (sample_rates, channel_modes, bits, intervals) = match session_type {
        SessionType::HEARING_AID_SOFTWARE_ENCODING_DATAPATH => (
            vec![16000, 24000],
            vec![ChannelMode::STEREO],
            vec![16],
            vec![20000],
        ),
        SessionType::HFP_SOFTWARE_ENCODING_DATAPATH | SessionType::HFP_SOFTWARE_DECODING_DATAPATH => (
            vec![8000, 16000, 32000],
            vec![ChannelMode::MONO],
            vec![16],
            vec![7500],
        ),
        SessionType::LE_AUDIO_SOFTWARE_ENCODING_DATAPATH
        | SessionType::LE_AUDIO_SOFTWARE_DECODING_DATAPATH
        | SessionType::LE_AUDIO_BROADCAST_SOFTWARE_ENCODING_DATAPATH
        | SessionType::LE_AUDIO_BROADCAST_SOFTWARE_DECODING_DATAPATH => (
            vec![8000, 16000, 24000, 32000, 44100, 48000],
            vec![ChannelMode::MONO, ChannelMode::STEREO],
            vec![16, 24, 32],
            vec![7500, 10000, 20000],
        ),
        _ => (
            vec![44100, 48000, 88200, 96000],
            vec![ChannelMode::MONO, ChannelMode::STEREO],
            vec![16, 24, 32],
            vec![0],
        ),
    };
    vec![AudioCapabilities::PcmCapabilities(PcmCapabilities {
        sampleRateHz: sample_rates,
        channelMode: channel_modes,
        bitsPerSample: bits,
        dataIntervalUs: intervals,
    })]
}

fn a2dp_offload_capabilities() -> Vec<AudioCapabilities> {
    let sbc = CodecCapabilities {
        codecType: CodecType::SBC,
        capabilities: CodecSpecificCaps::SbcCapabilities(SbcCapabilities {
            sampleRateHz: vec![44100, 48000],
            channelMode: vec![
                SbcChannelMode::MONO,
                SbcChannelMode::DUAL,
                SbcChannelMode::STEREO,
                SbcChannelMode::JOINT_STEREO,
            ],
            blockLength: vec![4, 8, 12, 16],
            numSubbands: vec![4, 8],
            allocMethod: vec![SbcAllocMethod::ALLOC_MD_S, SbcAllocMethod::ALLOC_MD_L],
            bitsPerSample: vec![16, 24],
            minBitpool: 2,
            maxBitpool: 250,
        }),
    };

    let aac_abr = crate::read_bool_prop("persist.vendor.qcom.bluetooth.aac_abr_support", false);
    let aac = CodecCapabilities {
        codecType: CodecType::AAC,
        capabilities: CodecSpecificCaps::AacCapabilities(AacCapabilities {
            objectType: vec![AacObjectType::MPEG2_LC],
            sampleRateHz: vec![44100, 48000],
            channelMode: vec![ChannelMode::MONO, ChannelMode::STEREO],
            variableBitRateSupported: true,
            bitsPerSample: vec![16, 24],
            adaptiveBitRateSupported: aac_abr,
        }),
    };

    let ldac = CodecCapabilities {
        codecType: CodecType::LDAC,
        capabilities: CodecSpecificCaps::LdacCapabilities(LdacCapabilities {
            sampleRateHz: vec![44100, 48000, 88200, 96000],
            channelMode: vec![
                LdacChannelMode::MONO,
                LdacChannelMode::DUAL,
                LdacChannelMode::STEREO,
            ],
            qualityIndex: vec![
                LdacQualityIndex::HIGH,
                LdacQualityIndex::MID,
                LdacQualityIndex::LOW,
                LdacQualityIndex::ABR,
            ],
            bitsPerSample: vec![16, 24, 32],
        }),
    };

    let aptx = CodecCapabilities {
        codecType: CodecType::APTX,
        capabilities: CodecSpecificCaps::AptxCapabilities(AptxCapabilities {
            sampleRateHz: vec![44100, 48000],
            channelMode: vec![ChannelMode::STEREO],
            bitsPerSample: vec![16],
        }),
    };

    let aptx_hd = CodecCapabilities {
        codecType: CodecType::APTX_HD,
        capabilities: CodecSpecificCaps::AptxCapabilities(AptxCapabilities {
            sampleRateHz: vec![44100, 48000],
            channelMode: vec![ChannelMode::STEREO],
            bitsPerSample: vec![16, 24],
        }),
    };

    let aptx_ad = CodecCapabilities {
        codecType: CodecType::APTX_ADAPTIVE,
        capabilities: CodecSpecificCaps::AptxAdaptiveCapabilities(AptxAdaptiveCapabilities {
            sampleRateHz: vec![44100, 48000, 96000],
            channelMode: vec![
                AptxAdaptiveChannelMode::JOINT_STEREO,
                AptxAdaptiveChannelMode::MONO,
                AptxAdaptiveChannelMode::DUAL_MONO,
                AptxAdaptiveChannelMode::TWS_STEREO,
            ],
            bitsPerSample: vec![16, 24],
            aptxMode: vec![
                AptxMode::HIGH_QUALITY,
                AptxMode::LOW_LATENCY,
                AptxMode::ULTRA_LOW_LATENCY,
            ],
            sinkBufferingMs: AptxSinkBuffering {
                minLowLatency: 20,
                maxLowLatency: 50,
                minHighQuality: 20,
                maxHighQuality: 50,
                minTws: 20,
                maxTws: 50,
            },
            ttp: AptxAdaptiveTimeToPlay {
                lowLowLatency: 0x45,
                highLowLatency: 0x45,
                lowHighQuality: 0x45,
                highHighQuality: 0x45,
                lowTws: 0x45,
                highTws: 0x45,
            },
            inputMode: AptxAdaptiveInputMode::STEREO,
            inputFadeDurationMs: 255,
            aptxAdaptiveConfigStream: vec![0; 11],
        }),
    };

    let opus = CodecCapabilities {
        codecType: CodecType::OPUS,
        capabilities: CodecSpecificCaps::OpusCapabilities(Some(OpusCapabilities {
            pcmBitDepth: vec![16, 24],
            samplingFrequencyHz: vec![48000],
            frameDurationUs: vec![10000, 20000],
            octetsPerFrame: vec![40, 80, 120, 160],
            blocksPerSdu: vec![1],
            channelMode: vec![ChannelMode::MONO, ChannelMode::STEREO],
        })),
    };

    vec![
        AudioCapabilities::A2dpCapabilities(sbc),
        AudioCapabilities::A2dpCapabilities(aac),
        AudioCapabilities::A2dpCapabilities(ldac),
        AudioCapabilities::A2dpCapabilities(aptx),
        AudioCapabilities::A2dpCapabilities(aptx_hd),
        AudioCapabilities::A2dpCapabilities(aptx_ad),
        AudioCapabilities::A2dpCapabilities(opus),
    ]
}

fn make_lc3_cap_single(sr_hz: i32, fd_us: i32, octets: i32, ch: ChannelMode) -> Lc3Capabilities {
    Lc3Capabilities {
        pcmBitDepth: vec![16, 24],
        samplingFrequencyHz: vec![sr_hz],
        frameDurationUs: vec![fd_us],
        octetsPerFrame: vec![octets],
        blocksPerSdu: vec![1],
        channelMode: vec![ch],
    }
}

fn empty_unicast_cap() -> UnicastCapability {
    UnicastCapability {
        codecType: CodecType::UNKNOWN,
        supportedChannel: AudioLocation::UNKNOWN,
        deviceCount: 0,
        channelCountPerDevice: 0,
        leAudioCodecCapabilities: UnicastCodecCaps::Lc3Capabilities(Lc3Capabilities::default()),
        audioLocation: None,
    }
}

fn empty_broadcast_cap() -> BroadcastCapability {
    BroadcastCapability {
        codecType: CodecType::UNKNOWN,
        supportedChannel: AudioLocation::UNKNOWN,
        channelCountPerStream: 0,
        leAudioCodecCapabilities: BroadcastCodecCaps::Lc3Capabilities(None),
        audioLocation: None,
    }
}

fn make_unicast_lc3(
    sr_hz: i32,
    fd_us: i32,
    octets: i32,
    stereo: bool,
    device_count: i32,
    ch_per_dev: i32,
) -> UnicastCapability {
    let (supported_ch, alloc_mask, ch_mode) = if stereo {
        (
            AudioLocation(AudioLocation::FRONT_LEFT.0 | AudioLocation::FRONT_RIGHT.0),
            alloc_mod::FRONT_LEFT | alloc_mod::FRONT_RIGHT,
            ChannelMode::STEREO,
        )
    } else {
        (AudioLocation::UNKNOWN, alloc_mod::FRONT_CENTER, ChannelMode::MONO)
    };
    UnicastCapability {
        codecType: CodecType::LC3,
        supportedChannel: supported_ch,
        deviceCount: device_count,
        channelCountPerDevice: ch_per_dev,
        leAudioCodecCapabilities: UnicastCodecCaps::Lc3Capabilities(make_lc3_cap_single(
            sr_hz, fd_us, octets, ch_mode,
        )),
        audioLocation: Some(AudioChannelAllocation { bitmask: alloc_mask }),
    }
}

/// Build discrete LE Audio hardware offload capability scenarios matching AOSP's
/// `le_audio_software_aidl.cc` parser (`octets_per_frame_map`: {30, 40, 60, 80, 100, 120}).
fn le_audio_offload_capabilities() -> Vec<AudioCapabilities> {
    let stereo_loc = AudioLocation(AudioLocation::FRONT_LEFT.0 | AudioLocation::FRONT_RIGHT.0);
    let stereo_mask = alloc_mod::FRONT_LEFT | alloc_mod::FRONT_RIGHT;

    // Standard LC3 profiles supported by both AOSP stack and QTI ADSP:
    // (sample_rate_hz, frame_duration_us, octets_per_frame, conversational_duplex)
    const PROFILES: &[(i32, i32, i32, bool)] = &[
        (16_000, 7_500, 30, true),   // 16_1
        (16_000, 10_000, 40, true),  // 16_2
        (24_000, 10_000, 60, true),  // 24_2
        (32_000, 10_000, 80, true),  // 32_2
        (48_000, 10_000, 100, false), // 48_2
        (48_000, 10_000, 120, false), // 48_4
    ];

    let mut caps = Vec::with_capacity(PROFILES.len() * 6);

    for &(sr, fd, oct, duplex) in PROFILES {
        // 1. Unicast Encode-only: 2 CIS stereo (TWS: 2 devices x 1 ch)
        caps.push(AudioCapabilities::LeAudioCapabilities(LeAudioCodecCapabilitiesSetting {
            unicastEncodeCapability: make_unicast_lc3(sr, fd, oct, true, 2, 1),
            unicastDecodeCapability: empty_unicast_cap(),
            broadcastCapability: empty_broadcast_cap(),
        }));
        // 2. Unicast Encode-only: 1 CIS stereo (headset: 1 device x 2 ch)
        caps.push(AudioCapabilities::LeAudioCapabilities(LeAudioCodecCapabilitiesSetting {
            unicastEncodeCapability: make_unicast_lc3(sr, fd, oct, true, 1, 2),
            unicastDecodeCapability: empty_unicast_cap(),
            broadcastCapability: empty_broadcast_cap(),
        }));
        // 3. Unicast Encode-only: Mono (1 device x 1 ch)
        caps.push(AudioCapabilities::LeAudioCapabilities(LeAudioCodecCapabilitiesSetting {
            unicastEncodeCapability: make_unicast_lc3(sr, fd, oct, false, 1, 1),
            unicastDecodeCapability: empty_unicast_cap(),
            broadcastCapability: empty_broadcast_cap(),
        }));

        if duplex {
            // 4. Conversational: TWS stereo sink (2x1) + mono mic source (1x1)
            caps.push(AudioCapabilities::LeAudioCapabilities(LeAudioCodecCapabilitiesSetting {
                unicastEncodeCapability: make_unicast_lc3(sr, fd, oct, true, 2, 1),
                unicastDecodeCapability: make_unicast_lc3(sr, fd, oct, false, 1, 1),
                broadcastCapability: empty_broadcast_cap(),
            }));
            // 5. Conversational: Headset stereo sink (1x2) + mono mic source (1x1)
            caps.push(AudioCapabilities::LeAudioCapabilities(LeAudioCodecCapabilitiesSetting {
                unicastEncodeCapability: make_unicast_lc3(sr, fd, oct, true, 1, 2),
                unicastDecodeCapability: make_unicast_lc3(sr, fd, oct, false, 1, 1),
                broadcastCapability: empty_broadcast_cap(),
            }));
            // 6. Conversational: Mono sink (1x1) + mono mic source (1x1)
            caps.push(AudioCapabilities::LeAudioCapabilities(LeAudioCodecCapabilitiesSetting {
                unicastEncodeCapability: make_unicast_lc3(sr, fd, oct, false, 1, 1),
                unicastDecodeCapability: make_unicast_lc3(sr, fd, oct, false, 1, 1),
                broadcastCapability: empty_broadcast_cap(),
            }));
        }
    }

    // Broadcast Stereo (2 BISes x 1 ch) for 16_2, 24_2, 48_2
    for &(sr, fd, oct) in &[(16_000, 10_000, 40), (24_000, 10_000, 60), (48_000, 10_000, 100)] {
        caps.push(AudioCapabilities::LeAudioCapabilities(LeAudioCodecCapabilitiesSetting {
            unicastEncodeCapability: empty_unicast_cap(),
            unicastDecodeCapability: empty_unicast_cap(),
            broadcastCapability: BroadcastCapability {
                codecType: CodecType::LC3,
                supportedChannel: stereo_loc,
                channelCountPerStream: 2,
                leAudioCodecCapabilities: BroadcastCodecCaps::Lc3Capabilities(Some(vec![Some(
                    make_lc3_cap_single(sr, fd, oct, ChannelMode::STEREO),
                )])),
                audioLocation: Some(AudioChannelAllocation { bitmask: stereo_mask }),
            },
        }));
    }

    caps
}

#[derive(Clone, Copy)]
struct Lc3Profile {
    sr_ltv: SamplingFrequency,
    sr_mask: i32,
    fd_ltv: FrameDuration,
    fd_mask: i32,
    sdu_us: i32,
    octets: i32,
    rtn: i32,
    max_latency_ms: i32,
}

const LC3_PROFILES_MEDIA: &[Lc3Profile] = &[
    // 48_2 (10 ms, 100 B, high reliability media)
    Lc3Profile {
        sr_ltv: SamplingFrequency::HZ48000,
        sr_mask: sup_sr_mod::HZ48000,
        fd_ltv: FrameDuration::US10000,
        fd_mask: sup_fd_mod::US10000,
        sdu_us: 10_000,
        octets: 100,
        rtn: 5,
        max_latency_ms: 20,
    },
    // 48_1 (7.5 ms, 75 B)
    Lc3Profile {
        sr_ltv: SamplingFrequency::HZ48000,
        sr_mask: sup_sr_mod::HZ48000,
        fd_ltv: FrameDuration::US7500,
        fd_mask: sup_fd_mod::US7500,
        sdu_us: 7_500,
        octets: 75,
        rtn: 5,
        max_latency_ms: 15,
    },
    // 24_2 (10 ms, 60 B)
    Lc3Profile {
        sr_ltv: SamplingFrequency::HZ24000,
        sr_mask: sup_sr_mod::HZ24000,
        fd_ltv: FrameDuration::US10000,
        fd_mask: sup_fd_mod::US10000,
        sdu_us: 10_000,
        octets: 60,
        rtn: 2,
        max_latency_ms: 10,
    },
    // 16_2 (10 ms, 40 B)
    Lc3Profile {
        sr_ltv: SamplingFrequency::HZ16000,
        sr_mask: sup_sr_mod::HZ16000,
        fd_ltv: FrameDuration::US10000,
        fd_mask: sup_fd_mod::US10000,
        sdu_us: 10_000,
        octets: 40,
        rtn: 2,
        max_latency_ms: 10,
    },
];

const LC3_PROFILES_CALL: &[Lc3Profile] = &[
    // 32_2 (10 ms, 80 B, SWB conversational)
    Lc3Profile {
        sr_ltv: SamplingFrequency::HZ32000,
        sr_mask: sup_sr_mod::HZ32000,
        fd_ltv: FrameDuration::US10000,
        fd_mask: sup_fd_mod::US10000,
        sdu_us: 10_000,
        octets: 80,
        rtn: 2,
        max_latency_ms: 10,
    },
    // 16_2 (10 ms, 40 B, WB conversational)
    Lc3Profile {
        sr_ltv: SamplingFrequency::HZ16000,
        sr_mask: sup_sr_mod::HZ16000,
        fd_ltv: FrameDuration::US10000,
        fd_mask: sup_fd_mod::US10000,
        sdu_us: 10_000,
        octets: 40,
        rtn: 2,
        max_latency_ms: 10,
    },
    // 16_1 (7.5 ms, 30 B)
    Lc3Profile {
        sr_ltv: SamplingFrequency::HZ16000,
        sr_mask: sup_sr_mod::HZ16000,
        fd_ltv: FrameDuration::US7500,
        fd_mask: sup_fd_mod::US7500,
        sdu_us: 7_500,
        octets: 30,
        rtn: 2,
        max_latency_ms: 8,
    },
];

fn device_supports_lc3_profile(
    caps: &[Option<LeAudioDeviceCapabilities>],
    p: &Lc3Profile,
    channels_needed: u32,
) -> bool {
    if caps.is_empty() {
        return true;
    }
    for cap in caps.iter().flatten() {
        if !matches!(cap.codecId, CodecId::Core(CoreCodecId::LC3)) {
            continue;
        }
        let mut sr_ok = true;
        let mut fd_ok = true;
        let mut oct_ok = true;
        let mut ch_ok = true;
        for ltv in &cap.codecSpecificCapabilities {
            match ltv {
                CodecSpecificCapabilitiesLtv::SupportedSamplingFrequencies(f) => {
                    sr_ok = (f.bitmask & p.sr_mask) != 0;
                }
                CodecSpecificCapabilitiesLtv::SupportedFrameDurations(d) => {
                    fd_ok = (d.bitmask & p.fd_mask) != 0;
                }
                CodecSpecificCapabilitiesLtv::SupportedOctetsPerCodecFrame(o) => {
                    oct_ok = p.octets >= o.min && p.octets <= o.max;
                }
                CodecSpecificCapabilitiesLtv::SupportedAudioChannelCounts(c) => {
                    if channels_needed <= 1 {
                        ch_ok = (c.bitmask & sup_ch_mod::ONE) != 0;
                    } else {
                        ch_ok = (c.bitmask & sup_ch_mod::TWO) != 0;
                    }
                }
                _ => {}
            }
        }
        if sr_ok && fd_ok && oct_ok && ch_ok {
            return true;
        }
    }
    false
}

fn default_lc3_datapath() -> LeAudioDataPathConfiguration {
    LeAudioDataPathConfiguration {
        dataPathId: ISO_DATA_PATH_PLATFORM_DEFAULT,
        dataPathConfiguration: DataPathConfiguration { configuration: None },
        isoDataPathConfiguration: IsoDataPathConfiguration {
            codecId: CodecId::Core(CoreCodecId::LC3),
            isTransparent: true,
            controllerDelayUs: 0,
            configuration: None,
        },
    }
}

fn build_ase_dir_cfg(
    p: &Lc3Profile,
    allocation: i32,
    target_latency: TargetLatency,
) -> AseDirectionConfiguration {
    let ch_count = (allocation.count_ones()).max(1) as i32;
    AseDirectionConfiguration {
        aseConfiguration: LeAudioAseConfiguration {
            targetLatency: target_latency,
            targetPhy: Phy::TWO_M,
            codecId: Some(CodecId::Core(CoreCodecId::LC3)),
            codecConfiguration: vec![
                CodecSpecificConfigurationLtv::SamplingFrequency(p.sr_ltv),
                CodecSpecificConfigurationLtv::FrameDuration(p.fd_ltv),
                CodecSpecificConfigurationLtv::AudioChannelAllocation(AudioChannelAllocation {
                    bitmask: allocation,
                }),
                CodecSpecificConfigurationLtv::OctetsPerCodecFrame(OctetsPerCodecFrame {
                    value: p.octets,
                }),
                CodecSpecificConfigurationLtv::CodecFrameBlocksPerSDU(CodecFrameBlocksPerSDU {
                    value: 1,
                }),
            ],
            vendorCodecConfiguration: None,
            metadata: None,
        },
        qosConfiguration: Some(LeAudioAseQosConfiguration {
            sduIntervalUs: p.sdu_us,
            framing: Framing::UNFRAMED,
            phy: vec![Phy::TWO_M],
            maxTransportLatencyMs: p.max_latency_ms,
            maxSdu: p.octets * ch_count,
            retransmissionNum: p.rtn,
            codedRates: 0,
            hdtRates: 0,
            hdtMicLength: 0,
            hdtPacketFormat: 0,
            maxSduForAbrCodec: None,
        }),
        dataPathConfiguration: Some(default_lc3_datapath()),
    }
}

fn extract_req_alloc(ase: &LeAudioAseConfiguration, fallback: i32) -> i32 {
    for ltv in &ase.codecConfiguration {
        if let CodecSpecificConfigurationLtv::AudioChannelAllocation(a) = ltv {
            return a.bitmask;
        }
    }
    fallback
}

/// Match LE Audio ASE configuration requirements against remote device LC3 capabilities.
pub fn select_le_audio_ase_configurations(
    remote_sink: Option<&[Option<LeAudioDeviceCapabilities>]>,
    remote_source: Option<&[Option<LeAudioDeviceCapabilities>]>,
    requirements: &[LeAudioConfigurationRequirement],
) -> Vec<LeAudioAseConfigurationSetting> {
    let sink_caps = remote_sink.unwrap_or(&[]);
    let src_caps = remote_source.unwrap_or(&[]);
    let mut results = Vec::with_capacity(requirements.len());

    for req in requirements {
        let is_call = (req.audioContext.bitmask
            & (audio_ctx_mod::CONVERSATIONAL
                | audio_ctx_mod::VOICE_ASSISTANTS
                | audio_ctx_mod::LIVE_AUDIO))
            != 0
            || req.sourceAseRequirement.is_some();
        let profiles = if is_call { LC3_PROFILES_CALL } else { LC3_PROFILES_MEDIA };

        let sink_cfgs = req.sinkAseRequirement.as_ref().map(|reqs| {
            let chosen = profiles
                .iter()
                .find(|p| device_supports_lc3_profile(sink_caps, p, 1))
                .unwrap_or(&profiles[0]);
            reqs.iter()
                .enumerate()
                .map(|(i, r)| {
                    let default_alloc = if i == 0 {
                        alloc_mod::FRONT_LEFT
                    } else {
                        alloc_mod::FRONT_RIGHT
                    };
                    let (alloc, lat) = match r {
                        Some(ar) => (
                            extract_req_alloc(&ar.aseConfiguration, default_alloc),
                            if ar.aseConfiguration.targetLatency != TargetLatency::UNDEFINED {
                                ar.aseConfiguration.targetLatency
                            } else {
                                TargetLatency::BALANCED_LATENCY_RELIABILITY
                            },
                        ),
                        None => (default_alloc, TargetLatency::BALANCED_LATENCY_RELIABILITY),
                    };
                    Some(build_ase_dir_cfg(chosen, alloc, lat))
                })
                .collect::<Vec<_>>()
        });

        let source_cfgs = req.sourceAseRequirement.as_ref().map(|reqs| {
            let chosen = LC3_PROFILES_CALL
                .iter()
                .find(|p| device_supports_lc3_profile(src_caps, p, 1))
                .unwrap_or(&LC3_PROFILES_CALL[1]);
            reqs.iter()
                .map(|r| {
                    let (alloc, lat) = match r {
                        Some(ar) => (
                            extract_req_alloc(&ar.aseConfiguration, alloc_mod::FRONT_LEFT),
                            if ar.aseConfiguration.targetLatency != TargetLatency::UNDEFINED {
                                ar.aseConfiguration.targetLatency
                            } else {
                                TargetLatency::BALANCED_LATENCY_RELIABILITY
                            },
                        ),
                        None => (
                            alloc_mod::FRONT_LEFT,
                            TargetLatency::BALANCED_LATENCY_RELIABILITY,
                        ),
                    };
                    Some(build_ase_dir_cfg(chosen, alloc, lat))
                })
                .collect::<Vec<_>>()
        });

        results.push(LeAudioAseConfigurationSetting {
            audioContext: AudioContext { bitmask: req.audioContext.bitmask },
            packing: Packing::SEQUENTIAL,
            sinkAseConfiguration: sink_cfgs,
            sourceAseConfiguration: source_cfgs,
            flags: req.flags.as_ref().map(|f| ConfigurationFlags { bitmask: f.bitmask }),
            latencySetting: None,
        });
    }
    results
}

/// Compute LE Audio QoS pair from requirement.
pub fn select_le_audio_qos(
    req: &LeAudioAseQosConfigurationRequirement,
) -> LeAudioAseQosConfigurationPair {
    let build_qos = |dir: &android_hardware_bluetooth_audio::aidl::android::hardware::bluetooth::audio::IBluetoothAudioProvider::LeAudioAseQosConfigurationRequirement::AseQosDirectionRequirement::AseQosDirectionRequirement| {
        let mut sdu_us = 10_000;
        let mut octets = 100;
        let mut blocks = 1;
        let mut ch = 1;
        for ltv in &dir.aseConfiguration.codecConfiguration {
            match ltv {
                CodecSpecificConfigurationLtv::FrameDuration(FrameDuration::US7500) => sdu_us = 7_500,
                CodecSpecificConfigurationLtv::FrameDuration(FrameDuration::US10000) => sdu_us = 10_000,
                CodecSpecificConfigurationLtv::OctetsPerCodecFrame(o) => octets = o.value.max(20),
                CodecSpecificConfigurationLtv::CodecFrameBlocksPerSDU(b) => blocks = b.value.max(1),
                CodecSpecificConfigurationLtv::AudioChannelAllocation(a) => {
                    ch = (a.bitmask.count_ones()).max(1) as i32;
                }
                _ => {}
            }
        }
        let max_sdu = octets * blocks * ch;
        let phy = if dir.preferredPhy.is_empty() {
            vec![Phy::TWO_M]
        } else {
            dir.preferredPhy.clone()
        };
        LeAudioAseQosConfiguration {
            sduIntervalUs: sdu_us,
            framing: dir.framing,
            phy,
            maxTransportLatencyMs: dir.maxTransportLatencyMs.clamp(8, 100),
            maxSdu: max_sdu,
            retransmissionNum: dir.preferredRetransmissionNum.clamp(1, 15),
            codedRates: 0,
            hdtRates: 0,
            hdtMicLength: 0,
            hdtPacketFormat: 0,
            maxSduForAbrCodec: None,
        }
    };

    LeAudioAseQosConfigurationPair {
        sinkQosConfiguration: req.sinkAseQosRequirement.as_ref().map(build_qos),
        sourceQosConfiguration: req.sourceAseQosRequirement.as_ref().map(build_qos),
    }
}

/// Return platform ADSP ISO datapath configuration for active sink/source streams.
pub fn select_le_audio_datapath(
    sink_cfg: Option<&StreamConfig>,
    source_cfg: Option<&StreamConfig>,
) -> LeAudioDataPathConfigurationPair {
    LeAudioDataPathConfigurationPair {
        inputConfig: source_cfg.map(|_| default_lc3_datapath()),
        outputConfig: sink_cfg.map(|_| default_lc3_datapath()),
    }
}

/// Build LE Audio Auracast broadcast configuration (LC3 48_2 / 24_2).
pub fn select_le_audio_broadcast_config(
    req: &LeAudioBroadcastConfigurationRequirement,
) -> LeAudioBroadcastConfigurationSetting {
    let profile = &LC3_PROFILES_MEDIA[0]; // 48 kHz, 10 ms, 100 octets
    let mut subgroups = Vec::new();
    let mut total_bis = 0;

    for sg in &req.subgroupConfigurationRequirements {
        let bis_cnt = sg.bisNumPerSubgroup.clamp(1, 2);
        total_bis += bis_cnt;
        let alloc = if bis_cnt == 1 {
            alloc_mod::FRONT_LEFT | alloc_mod::FRONT_RIGHT
        } else {
            alloc_mod::FRONT_LEFT
        };
        let bis_cfg = LeAudioBisConfiguration {
            codecId: CodecId::Core(CoreCodecId::LC3),
            codecConfiguration: vec![
                CodecSpecificConfigurationLtv::SamplingFrequency(profile.sr_ltv),
                CodecSpecificConfigurationLtv::FrameDuration(profile.fd_ltv),
                CodecSpecificConfigurationLtv::AudioChannelAllocation(AudioChannelAllocation {
                    bitmask: alloc,
                }),
                CodecSpecificConfigurationLtv::OctetsPerCodecFrame(OctetsPerCodecFrame {
                    value: profile.octets,
                }),
                CodecSpecificConfigurationLtv::CodecFrameBlocksPerSDU(CodecFrameBlocksPerSDU {
                    value: 1,
                }),
            ],
            vendorCodecConfiguration: Vec::new(),
            metadata: None,
        };
        subgroups.push(LeAudioBroadcastSubgroupConfiguration {
            bisConfigurations: vec![LeAudioSubgroupBisConfiguration {
                numBis: bis_cnt,
                bisConfiguration: bis_cfg,
            }],
            vendorCodecConfiguration: None,
        });
    }

    LeAudioBroadcastConfigurationSetting {
        sduIntervalUs: profile.sdu_us,
        numBis: total_bis.max(1),
        maxSduOctets: profile.octets,
        maxTransportLatencyMs: 60,
        retransmitionNum: 4,
        phy: vec![Phy::TWO_M],
        packing: Packing::SEQUENTIAL,
        framing: Framing::UNFRAMED,
        dataPathConfiguration: Some(default_lc3_datapath()),
        subgroupsConfigurations: subgroups,
    }
}

pub fn select_le_audio_broadcast_datapath(
    _ctx: &AudioContext,
    _stream_map: &[BroadcastStreamMap],
) -> LeAudioDataPathConfiguration {
    default_lc3_datapath()
}
