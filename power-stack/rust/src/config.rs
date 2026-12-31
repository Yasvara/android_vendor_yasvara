// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! SM8735 (`onyx` / POCO F7) static node descriptors, ADPF profiles, and mode/boost actions.
//!
//! Replaces runtime JSON parsing (`powerhint.json` + `libperfmgr`) with compile-time
//! constant tables verified against `cf49eff5` sysfs nodes.

/// Persistent sysfs/proc/dev node IDs (opened once at service init with `O_CLOEXEC`).
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NodeId {
    Policy0AdaptiveHigh = 0,
    Policy0AdaptiveLow = 1,
    Policy0AdaptiveLevel1 = 2,
    Policy2AdaptiveHigh = 3,
    Policy2AdaptiveLow = 4,
    Policy2AdaptiveLevel1 = 5,
    Policy5AdaptiveHigh = 6,
    Policy5AdaptiveLow = 7,
    Policy5AdaptiveLevel1 = 8,
    WaltSchedBoost = 9,
    WaltBusyHystEnableCpus = 10,
    WaltBusyHystNs = 11,
    WaltSchedUpmigrate = 12,
    WaltSchedDownmigrate = 13,
    WaltSchedIdleEnough = 14,
    Cpu0CoreCtlMinCpus = 15,
    Cpu0CoreCtlEnable = 16,
    Cpu2CoreCtlEnable = 17,
    Cpu5CoreCtlEnable = 18,
    Cpu0CoreCtlMinPartialCpus = 19,
    Cpu0CoreCtlOfflineDelayMs = 20,
    Cpu0WaltPl = 21,
    Cpu2WaltPl = 22,
    Cpu0WaltHispeedLoad = 23,
    Cpu2WaltHispeedFreq = 24,
    Cpu0WaltRtgBoostFreq = 25,
    Cpu2WaltRtgBoostFreq = 26,
    Cpu7WaltRtgBoostFreq = 27,
    LlccMaxFreq = 28,
    LlccSampleMs = 29,
    LlccIoPercent = 30,
    LlccHystLength = 31,
    LlccHistMemory = 32,
    LlccHystTriggerCount = 33,
    CpuDmaLatency = 34,
    MsmPerfCpuMaxFreq = 35,
    MsmPerfCpuMinFreq = 36,
    PropPowerhalInteraction = 37,
    NocBwCpu = 38,
    NocBwGpu = 39,
}

pub const NODE_COUNT: usize = 40;

/// `/dev/cpu_dma_latency` expects a 4-byte native-endian `s32` (`count == sizeof(s32)`).
/// Writing ASCII hits `kstrtos32_from_user(..., 16)` (base 16), which rejects `"2000000000"` with `-ERANGE`.
pub const CPU_DMA_LATENCY_DEFAULT_US: i32 = 2_000_000_000;
pub const CPU_DMA_LATENCY_DEFAULT_BYTES: [u8; 4] = CPU_DMA_LATENCY_DEFAULT_US.to_ne_bytes();
pub const CPU_DMA_LATENCY_LOCK_US: i32 = 1;
pub const CPU_DMA_LATENCY_LOCK_BYTES: [u8; 4] = CPU_DMA_LATENCY_LOCK_US.to_ne_bytes();

/// Default reset values for every static node (matching `powerhint.json` `DefaultIndex`).
pub const NODE_DEFAULTS: [&[u8]; NODE_COUNT] = [
    b"0",                                                                           // 0: Policy0AdaptiveHigh
    b"0",                                                                           // 1: Policy0AdaptiveLow
    b"0",                                                                           // 2: Policy0AdaptiveLevel1
    b"0",                                                                           // 3: Policy2AdaptiveHigh
    b"0",                                                                           // 4: Policy2AdaptiveLow
    b"0",                                                                           // 5: Policy2AdaptiveLevel1
    b"0",                                                                           // 6: Policy5AdaptiveHigh
    b"0",                                                                           // 7: Policy5AdaptiveLow
    b"0",                                                                           // 8: Policy5AdaptiveLevel1
    b"0",                                                                           // 9: WaltSchedBoost
    b"0",                                                                           // 10: WaltBusyHystEnableCpus
    b"0",                                                                           // 11: WaltBusyHystNs
    b"95 95 95",                                                                    // 12: WaltSchedUpmigrate
    b"85 85 85",                                                                    // 13: WaltSchedDownmigrate
    b"30",                                                                          // 14: WaltSchedIdleEnough
    b"1",                                                                           // 15: Cpu0CoreCtlMinCpus
    b"0",                                                                           // 16: Cpu0CoreCtlEnable
    b"0",                                                                           // 17: Cpu2CoreCtlEnable
    b"1",                                                                           // 18: Cpu5CoreCtlEnable
    b"0",                                                                           // 19: Cpu0CoreCtlMinPartialCpus
    b"100",                                                                         // 20: Cpu0CoreCtlOfflineDelayMs
    b"0",                                                                           // 21: Cpu0WaltPl
    b"0",                                                                           // 22: Cpu2WaltPl
    b"90",                                                                          // 23: Cpu0WaltHispeedLoad
    b"1190400",                                                                     // 24: Cpu2WaltHispeedFreq
    b"614400",                                                                      // 25: Cpu0WaltRtgBoostFreq
    b"787200",                                                                      // 26: Cpu2WaltRtgBoostFreq
    b"0",                                                                           // 27: Cpu7WaltRtgBoostFreq
    b"1211200",                                                                     // 28: LlccMaxFreq
    b"4",                                                                           // 29: LlccSampleMs
    b"80",                                                                          // 30: LlccIoPercent
    b"0",                                                                           // 31: LlccHystLength
    b"20",                                                                          // 32: LlccHistMemory
    b"3",                                                                           // 33: LlccHystTriggerCount
    &CPU_DMA_LATENCY_DEFAULT_BYTES,                                                 // 34: CpuDmaLatency
    b"0:9999999 1:9999999 2:9999999 3:9999999 4:9999999 5:9999999 6:9999999 7:9999999", // 35: MsmPerfCpuMaxFreq
    b"0:0 1:0 2:0 3:0 4:0 5:0 6:0 7:0",                                            // 36: MsmPerfCpuMinFreq
    b"0",                                                                           // 37: PropPowerhalInteraction
    b"gear=1",                                                                      // 38: NocBwCpu (1=low..4=veryhigh)
    b"gear=1",                                                                      // 39: NocBwGpu (1=low..4=veryhigh)
];

/// ADPF PID + Heuristic Boost profile (matches `powerhint.json` `ADPF_DEFAULT` and `ADPF_SF`).
#[derive(Clone, Copy, Debug)]
pub struct AdpfProfile {
    pub pid_on: bool,
    pub pid_po: f64,
    pub pid_pu: f64,
    pub pid_i: f64,
    pub pid_i_init: i64,
    pub pid_i_high: i64,
    pub pid_i_low: i64,
    pub pid_do: f64,
    pub pid_du: f64,
    pub sampling_window_p: usize,
    pub sampling_window_i: usize,
    pub sampling_window_d: usize,
    pub uclamp_min_init: u16,
    pub uclamp_min_load_up: u16,
    pub uclamp_min_load_reset: u16,
    pub uclamp_min_high: u16,
    pub uclamp_min_low: u16,
    pub reporting_rate_limit_ns: i64,
    pub target_time_factor: f64,
    pub stale_time_factor: f64,
    pub heuristic_boost_on: bool,
    pub hboost_moderate_jank_thresh: u32,
    pub hboost_severe_jank_thresh: u32,
    pub hboost_off_max_avg_ratio: f64,
    pub hboost_severe_jank_pid_pu: f64,
    pub hboost_uclamp_min_ceiling_lo: u16,
    pub hboost_uclamp_min_ceiling_hi: u16,
    pub hboost_uclamp_min_floor_lo: u16,
    pub hboost_uclamp_min_floor_hi: u16,
    pub jank_check_time_factor: f64,
    pub low_fps_threshold: u32,
    pub max_records_num: usize,
}

impl AdpfProfile {
    #[inline]
    pub fn pid_i_high_div_i(&self) -> i64 {
        if self.pid_i > 0.0 {
            (self.pid_i_high as f64 / self.pid_i) as i64
        } else {
            0
        }
    }

    #[inline]
    pub fn pid_i_low_div_i(&self) -> i64 {
        if self.pid_i > 0.0 {
            (self.pid_i_low as f64 / self.pid_i) as i64
        } else {
            0
        }
    }
}

pub const ADPF_DEFAULT: AdpfProfile = AdpfProfile {
    pid_on: true,
    pid_po: 5.0,
    pid_pu: 3.0,
    pid_i: 0.001,
    pid_i_init: 180,
    // SM8735 CPU0-1 (policy0) capacity is 617; lift uclamp_min_high to 720 so ADPF can migrate
    // busy 120 Hz RenderThreads off the 2.0 GHz cluster onto policy2/5 (cap 859..923, 2.8-3.0 GHz)
    // while keeping idle uclamp_min_low = 0.
    pid_i_high: 720,
    pid_i_low: -120,
    pid_do: 500.0,
    pid_du: 0.0,
    sampling_window_p: 1,
    sampling_window_i: 0,
    sampling_window_d: 1,
    uclamp_min_init: 180,
    uclamp_min_load_up: 256,
    uclamp_min_load_reset: 384,
    uclamp_min_high: 720,
    uclamp_min_low: 0,
    reporting_rate_limit_ns: 83_333_330,
    target_time_factor: 1.0,
    stale_time_factor: 10.0,
    heuristic_boost_on: true,
    hboost_moderate_jank_thresh: 2,
    hboost_severe_jank_thresh: 4,
    hboost_off_max_avg_ratio: 4.0,
    hboost_severe_jank_pid_pu: 0.5,
    hboost_uclamp_min_ceiling_lo: 720,
    hboost_uclamp_min_ceiling_hi: 920,
    hboost_uclamp_min_floor_lo: 180,
    hboost_uclamp_min_floor_hi: 480,
    jank_check_time_factor: 1.2,
    low_fps_threshold: 25,
    max_records_num: 50,
};

pub const ADPF_SF: AdpfProfile = AdpfProfile {
    pid_on: true,
    pid_po: 5.0,
    pid_pu: 3.0,
    pid_i: 0.001,
    pid_i_init: 220,
    pid_i_high: 720,
    pid_i_low: -120,
    pid_do: 500.0,
    pid_du: 0.0,
    sampling_window_p: 1,
    sampling_window_i: 0,
    sampling_window_d: 1,
    uclamp_min_init: 200,
    uclamp_min_load_up: 280,
    uclamp_min_load_reset: 384,
    uclamp_min_high: 720,
    uclamp_min_low: 0,
    reporting_rate_limit_ns: 83_333_330,
    target_time_factor: 1.0,
    stale_time_factor: 10.0,
    heuristic_boost_on: true,
    hboost_moderate_jank_thresh: 2,
    hboost_severe_jank_thresh: 4,
    hboost_off_max_avg_ratio: 4.0,
    hboost_severe_jank_pid_pu: 0.5,
    hboost_uclamp_min_ceiling_lo: 720,
    hboost_uclamp_min_ceiling_hi: 920,
    hboost_uclamp_min_floor_lo: 220,
    hboost_uclamp_min_floor_hi: 480,
    jank_check_time_factor: 1.15,
    low_fps_threshold: 25,
    max_records_num: 50,
};
