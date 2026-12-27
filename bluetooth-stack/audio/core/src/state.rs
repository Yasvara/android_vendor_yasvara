// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Pure-Rust Bluetooth audio session state machine, PAL `tCTRL_ACK` mappings,
//! SW FMQ sizing formulas, and the `#[repr(C)]` in-process bridge types shared
//! between `btaudio_offload_if.so` and `android.hardware.bluetooth.audio_sw.so`.

/// Maximum number of `SessionType` slots (AIDL V6 defines 0..=18).
pub const MAX_SESSIONS: usize = 20;

/// PAL `tSESSION_TYPE` / AIDL V6 `SessionType` numeric IDs.
pub mod session_type {
    pub const UNKNOWN: u32 = 0;
    pub const A2DP_SW_ENC: u32 = 1;
    pub const A2DP_HW_ENC: u32 = 2;
    pub const HEARING_AID_SW_ENC: u32 = 3;
    pub const LE_AUDIO_SW_ENC: u32 = 4;
    pub const LE_AUDIO_SW_DEC: u32 = 5;
    pub const LE_AUDIO_HW_ENC: u32 = 6;
    pub const LE_AUDIO_HW_DEC: u32 = 7;
    pub const LE_AUDIO_BROADCAST_SW_ENC: u32 = 8;
    pub const LE_AUDIO_BROADCAST_HW_ENC: u32 = 9;
    pub const A2DP_SW_DEC: u32 = 10;
    pub const A2DP_HW_DEC: u32 = 11;
    pub const HFP_SW_ENC: u32 = 12;
    pub const HFP_SW_DEC: u32 = 13;
    pub const HFP_HW_OFFLOAD: u32 = 14;
    pub const LE_AUDIO_PERIPHERAL_HW_ENC: u32 = 15;
    pub const LE_AUDIO_PERIPHERAL_HW_DEC: u32 = 16;
    pub const LE_AUDIO_BROADCAST_SW_DEC: u32 = 17;
    pub const LE_AUDIO_BROADCAST_HW_DEC: u32 = 18;

    #[inline]
    pub const fn is_software(st: u32) -> bool {
        matches!(
            st,
            A2DP_SW_ENC
                | HEARING_AID_SW_ENC
                | LE_AUDIO_SW_ENC
                | LE_AUDIO_SW_DEC
                | LE_AUDIO_BROADCAST_SW_ENC
                | A2DP_SW_DEC
                | HFP_SW_ENC
                | HFP_SW_DEC
                | LE_AUDIO_BROADCAST_SW_DEC
        )
    }

    #[inline]
    pub const fn is_hardware_offload(st: u32) -> bool {
        matches!(
            st,
            A2DP_HW_ENC
                | LE_AUDIO_HW_ENC
                | LE_AUDIO_HW_DEC
                | LE_AUDIO_BROADCAST_HW_ENC
                | A2DP_HW_DEC
                | HFP_HW_OFFLOAD
                | LE_AUDIO_PERIPHERAL_HW_ENC
                | LE_AUDIO_PERIPHERAL_HW_DEC
                | LE_AUDIO_BROADCAST_HW_DEC
        )
    }

    #[inline]
    pub const fn is_le_audio(st: u32) -> bool {
        matches!(
            st,
            LE_AUDIO_SW_ENC
                | LE_AUDIO_SW_DEC
                | LE_AUDIO_HW_ENC
                | LE_AUDIO_HW_DEC
                | LE_AUDIO_BROADCAST_SW_ENC
                | LE_AUDIO_BROADCAST_HW_ENC
                | LE_AUDIO_PERIPHERAL_HW_ENC
                | LE_AUDIO_PERIPHERAL_HW_DEC
                | LE_AUDIO_BROADCAST_SW_DEC
                | LE_AUDIO_BROADCAST_HW_DEC
        )
    }
}

/// PAL `tCTRL_ACK` values returned by `audio_start_stream_api` / `audio_stop_stream_api`.
#[repr(i32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CtrlAck {
    Success = 0,
    Unsupported = 1,
    Failure = 2,
    Pending = 3,
    IncallFailure = 4,
    DisconnectInProgress = 5,
    SktDisconnected = 6,
    Unknown = 7,
    Reconfiguration = 8,
}

impl CtrlAck {
    /// Convert AIDL `BluetoothAudioStatus` (`0=UNKNOWN, 1=SUCCESS, 2=UNSUPPORTED, 3=FAILURE, 4=RECONFIGURATION`).
    #[inline]
    pub const fn from_bt_audio_status(status: i32) -> Self {
        match status {
            1 => Self::Success,
            2 => Self::Unsupported,
            3 => Self::Failure,
            4 => Self::Reconfiguration,
            _ => Self::Unknown,
        }
    }
}

/// AudioCoreHAL `reconfig_cb` state values (`AudioExtension.cpp`).
#[repr(i32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReconfigState {
    SessionSuspend = 0,
    SessionResume = 1,
    ChannelMono = 2,
    ChannelStereo = 3,
}

/// Session stream lifecycle state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StreamState {
    Disconnected,
    Stopped,
    Starting,
    Started,
    Stopping,
    Suspended,
    WaitForReconfig,
    Disabled,
}

impl StreamState {
    /// State transition triggered when `audio_start_stream` succeeds/fails with `ack`.
    pub fn on_start_ack(self, ack: CtrlAck) -> Self {
        match ack {
            CtrlAck::Success => Self::Started,
            CtrlAck::Reconfiguration => Self::WaitForReconfig,
            CtrlAck::SktDisconnected | CtrlAck::DisconnectInProgress => Self::Disconnected,
            _ => Self::Stopped,
        }
    }

    /// State transition triggered when `audio_suspend_stream` / `audio_stop_stream` completes.
    pub fn on_suspend_ack(self, is_suspend: bool, ack: CtrlAck) -> Self {
        match ack {
            CtrlAck::Success => {
                if is_suspend {
                    Self::Suspended
                } else {
                    Self::Stopped
                }
            }
            CtrlAck::SktDisconnected | CtrlAck::DisconnectInProgress => Self::Disconnected,
            _ => Self::Stopped,
        }
    }

    /// Transition invoked by `clear_a2dpsuspend_flag()`.
    pub fn clear_suspend_flag(self) -> Self {
        match self {
            Self::Suspended | Self::WaitForReconfig => Self::Stopped,
            other => other,
        }
    }
}

/// Compute AOSP-compatible SW data FMQ capacity in bytes for a software `SessionType`.
pub fn compute_sw_fmq_bytes(
    session_type: u32,
    sample_rate_hz: u32,
    channel_count: u32,
    bits_per_sample: u32,
    data_interval_us: u32,
) -> usize {
    let sr = sample_rate_hz.max(8_000) as usize;
    let ch = channel_count.clamp(1, 2) as usize;
    let bps_bytes = (bits_per_sample.max(16) / 8) as usize;
    let frame_bytes = ch * bps_bytes;

    match session_type {
        // AOSP A2dpSoftwareAudioProvider: 48 kHz * 2ch * 2B * 40ms = 7680 B (or scaled for 96k/32bit)
        session_type::A2DP_SW_ENC | session_type::A2DP_SW_DEC => {
            let interval_us = if data_interval_us == 0 { 20_000 } else { data_interval_us as usize };
            let frames = (sr * interval_us).div_ceil(1_000_000);
            (frames * frame_bytes * 2).max(7680)
        }
        // AOSP HearingAidAudioProvider: 3584 B minimum
        session_type::HEARING_AID_SW_ENC => 3584,
        // AOSP LeAudioSoftwareAudioProvider: 2 * ceil(sr/1000 * interval/1000) * frame_bytes
        session_type::LE_AUDIO_SW_ENC
        | session_type::LE_AUDIO_SW_DEC
        | session_type::LE_AUDIO_BROADCAST_SW_ENC
        | session_type::LE_AUDIO_BROADCAST_SW_DEC => {
            let interval_us = if data_interval_us == 0 { 10_000 } else { data_interval_us as usize };
            let frames = (sr * interval_us).div_ceil(1_000_000);
            (frames * frame_bytes * 2).max(3840)
        }
        // AOSP HfpSoftwareAudioProvider: 2 * 7.5ms * sr * frame_bytes
        session_type::HFP_SW_ENC | session_type::HFP_SW_DEC => {
            let frames = (sr * 7_500).div_ceil(1_000_000);
            (frames * frame_bytes * 2).max(1920)
        }
        _ => 7680,
    }
}

/// C-ABI `PcmConfiguration` passed from `btaudio_offload_if.so` to `android.hardware.bluetooth.audio_sw.so`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SwPcmConfig {
    pub sample_rate_hz: i32,
    /// `0=UNKNOWN, 1=MONO, 2=STEREO, 3=DUALMONO`
    pub channel_mode: i8,
    pub bits_per_sample: i8,
    pub _pad0: [u8; 2],
    pub data_interval_us: i32,
}

/// C-ABI `PresentationPosition` passed across the in-process SW bridge.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SwPresentationPos {
    pub remote_delay_ns: i64,
    pub transmitted_octets: i64,
    pub tv_sec: i64,
    pub tv_nsec: i64,
}

/// C-ABI playback track metadata (mirrors Android `playback_track_metadata_t`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct SwPlaybackTrackMeta {
    pub usage: i32,
    pub content_type: i32,
    pub gain: f32,
}

/// C-ABI record track metadata (mirrors Android `record_track_metadata_t`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct SwRecordTrackMeta {
    pub source: i32,
    pub gain: f32,
    pub dest_device: u32,
    pub dest_device_address: [u8; 32],
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ctrl_ack_mapping() {
        assert_eq!(CtrlAck::from_bt_audio_status(0), CtrlAck::Unknown);
        assert_eq!(CtrlAck::from_bt_audio_status(1), CtrlAck::Success);
        assert_eq!(CtrlAck::from_bt_audio_status(2), CtrlAck::Unsupported);
        assert_eq!(CtrlAck::from_bt_audio_status(3), CtrlAck::Failure);
        assert_eq!(CtrlAck::from_bt_audio_status(4), CtrlAck::Reconfiguration);
    }

    #[test]
    fn test_stream_state_transitions() {
        let s = StreamState::Stopped;
        assert_eq!(s.on_start_ack(CtrlAck::Success), StreamState::Started);
        assert_eq!(s.on_start_ack(CtrlAck::Reconfiguration), StreamState::WaitForReconfig);
        assert_eq!(s.on_start_ack(CtrlAck::Failure), StreamState::Stopped);
        assert_eq!(
            StreamState::Started.on_suspend_ack(true, CtrlAck::Success),
            StreamState::Suspended
        );
        assert_eq!(StreamState::Suspended.clear_suspend_flag(), StreamState::Stopped);
        assert_eq!(StreamState::WaitForReconfig.clear_suspend_flag(), StreamState::Stopped);
        assert_eq!(StreamState::Started.clear_suspend_flag(), StreamState::Started);
    }

    #[test]
    fn test_sw_fmq_sizing() {
        assert_eq!(compute_sw_fmq_bytes(session_type::A2DP_SW_ENC, 48_000, 2, 16, 20_000), 7680);
        assert_eq!(compute_sw_fmq_bytes(session_type::HEARING_AID_SW_ENC, 16_000, 2, 16, 20_000), 3584);
        assert_eq!(compute_sw_fmq_bytes(session_type::LE_AUDIO_SW_ENC, 48_000, 2, 16, 10_000), 3840);
        assert!(compute_sw_fmq_bytes(session_type::A2DP_SW_ENC, 96_000, 2, 24, 20_000) >= 23_040);
    }
}
