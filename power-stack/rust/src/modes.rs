// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Zero-allocation Power Mode / Boost State Machine with Hardware CRC32C O(1) Lookup.
//!
//! Replaces `libperfmgr`'s `std::unordered_map<std::string, ...>` and JSON action lists
//! with a deterministic bitmask state machine that emits only changed sysfs writes
//! and respects Pentas Clock Envelope + `mi_thermal_engine` ceilings.

use crate::ceiling::{CeilingState, MSM_PERF_UNCAPPED_KHZ};
use crate::config::{CPU_DMA_LATENCY_LOCK_BYTES, NodeId, NODE_COUNT, NODE_DEFAULTS};
use crate::fmt::fmt_msm_perf_freqs;
use crate::simd::{crc32c, crc32c_const};

/// Canonical hint/mode IDs supported on SM8735 (`onyx`).
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HintId {
    Interaction = 0,
    Launch = 1,
    CameraStreamingLow = 2,
    CameraStreamingMid = 3,
    CameraStreamingHigh = 4,
    CameraLaunch = 5,
    SustainedPerformance = 6,
    FixedPerformance = 7,
    LowPower = 8,
    ExpensiveRendering = 9,
    DisplayInactive = 10,
    Game = 11,
    GameLoading = 12,
    DoubleTapToWake = 13,
    AudioStreamingLowLatency = 14,
    DeviceIdle = 15,
    Interactive = 16,
}

pub const HINT_COUNT: usize = 17;

/// Hard bounds for `CAMERA_LAUNCH` (`/dev/cpu_dma_latency = 1 us` hold) so no
/// caller can lock out deep CPU C-states indefinitely.
const DEFAULT_CAMERA_LAUNCH_MS: i32 = 1000;
const MAX_CAMERA_LAUNCH_MS: i32 = 5000;

/// Compile-time CRC32C hash table for O(1) string-to-`HintId` lookup (e.g. `IPowerExt` or debug).
const HINT_HASH_TABLE: [(u32, &[u8], HintId); HINT_COUNT] = [
    (crc32c_const(b"INTERACTION"), b"INTERACTION", HintId::Interaction),
    (crc32c_const(b"LAUNCH"), b"LAUNCH", HintId::Launch),
    (crc32c_const(b"CAMERA_STREAMING_LOW"), b"CAMERA_STREAMING_LOW", HintId::CameraStreamingLow),
    (crc32c_const(b"CAMERA_STREAMING_MID"), b"CAMERA_STREAMING_MID", HintId::CameraStreamingMid),
    (crc32c_const(b"CAMERA_STREAMING_HIGH"), b"CAMERA_STREAMING_HIGH", HintId::CameraStreamingHigh),
    (crc32c_const(b"CAMERA_LAUNCH"), b"CAMERA_LAUNCH", HintId::CameraLaunch),
    (crc32c_const(b"SUSTAINED_PERFORMANCE"), b"SUSTAINED_PERFORMANCE", HintId::SustainedPerformance),
    (crc32c_const(b"FIXED_PERFORMANCE"), b"FIXED_PERFORMANCE", HintId::FixedPerformance),
    (crc32c_const(b"LOW_POWER"), b"LOW_POWER", HintId::LowPower),
    (crc32c_const(b"EXPENSIVE_RENDERING"), b"EXPENSIVE_RENDERING", HintId::ExpensiveRendering),
    (crc32c_const(b"DISPLAY_INACTIVE"), b"DISPLAY_INACTIVE", HintId::DisplayInactive),
    (crc32c_const(b"GAME"), b"GAME", HintId::Game),
    (crc32c_const(b"GAME_LOADING"), b"GAME_LOADING", HintId::GameLoading),
    (crc32c_const(b"DOUBLE_TAP_TO_WAKE"), b"DOUBLE_TAP_TO_WAKE", HintId::DoubleTapToWake),
    (crc32c_const(b"AUDIO_STREAMING_LOW_LATENCY"), b"AUDIO_STREAMING_LOW_LATENCY", HintId::AudioStreamingLowLatency),
    (crc32c_const(b"DEVICE_IDLE"), b"DEVICE_IDLE", HintId::DeviceIdle),
    (crc32c_const(b"INTERACTIVE"), b"INTERACTIVE", HintId::Interactive),
];

/// O(1) hardware CRC32C lookup from ASCII hint name to `HintId`.
#[inline]
pub fn lookup_hint_by_name(name: &[u8]) -> Option<HintId> {
    let h = crc32c(name);
    let mut i = 0;
    while i < HINT_HASH_TABLE.len() {
        let (entry_h, entry_name, id) = HINT_HASH_TABLE[i];
        if entry_h == h && entry_name == name {
            return Some(id);
        }
        i += 1;
    }
    None
}

/// C-ABI descriptor for a single pending sysfs/property write emitted by `reconcile()`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct NodeWriteOp {
    pub node_id: u8,
    pub len: u8,
    pub payload: [u8; 96],
}

impl NodeWriteOp {
    pub const fn empty() -> Self {
        Self {
            node_id: 0,
            len: 0,
            payload: [0; 96],
        }
    }

    fn from_slice(node: NodeId, data: &[u8]) -> Self {
        let mut op = Self::empty();
        op.node_id = node as u8;
        let n = if data.len() > 96 { 96 } else { data.len() };
        let mut i = 0;
        while i < n {
            op.payload[i] = data[i];
            i += 1;
        }
        op.len = n as u8;
        op
    }
}

/// Mode/boost state machine tracking active hints and timed deadlines.
pub struct ModeEngine {
    /// Bitmask of currently active hints.
    active_mask: u32,
    /// Expiry timestamp in ms (`0` = indefinite until explicitly ended).
    deadlines_ms: [i64; HINT_COUNT],
    /// Last emitted payload hash (CRC32C) per node to suppress redundant sysfs writes.
    last_written_crc: [u32; NODE_COUNT],
    /// Whether initial reset-on-init has run.
    initialized: bool,
}

impl ModeEngine {
    pub const fn new() -> Self {
        Self {
            active_mask: 0,
            deadlines_ms: [0; HINT_COUNT],
            last_written_crc: [0; NODE_COUNT],
            initialized: false,
        }
    }

    #[inline]
    pub fn is_active(&self, id: HintId) -> bool {
        (self.active_mask & (1u32 << (id as u8))) != 0
    }

    #[inline]
    pub fn active_mask(&self) -> u32 {
        self.active_mask
    }

    /// Enables a hint indefinitely (`duration_ms == 0`) or for `duration_ms > 0`.
    pub fn set_hint(&mut self, id: HintId, enabled: bool, duration_ms: i32, now_ms: i64) {
        let bit = 1u32 << (id as u8);
        if !enabled || duration_ms < 0 {
            self.active_mask &= !bit;
            self.deadlines_ms[id as usize] = 0;
            return;
        }
        // Sustained performance suppresses transient boost hints (LAUNCH, INTERACTION, CAMERA_LAUNCH).
        if self.is_active(HintId::SustainedPerformance)
            && matches!(id, HintId::Interaction | HintId::Launch | HintId::CameraLaunch)
        {
            return;
        }
        // Always bound CAMERA_LAUNCH so /dev/cpu_dma_latency = 1 us can never be held indefinitely.
        let eff_duration_ms = if id == HintId::CameraLaunch {
            if duration_ms == 0 {
                DEFAULT_CAMERA_LAUNCH_MS
            } else if duration_ms > MAX_CAMERA_LAUNCH_MS {
                MAX_CAMERA_LAUNCH_MS
            } else {
                duration_ms
            }
        } else {
            duration_ms
        };
        self.active_mask |= bit;
        if eff_duration_ms > 0 {
            let new_deadline = now_ms.saturating_add(eff_duration_ms as i64);
            if new_deadline > self.deadlines_ms[id as usize] {
                self.deadlines_ms[id as usize] = new_deadline;
            }
        } else {
            self.deadlines_ms[id as usize] = 0;
        }
    }

    /// Expires any timed hints whose deadline `<= now_ms`. Returns next earliest deadline (`0` if none).
    pub fn expire_hints(&mut self, now_ms: i64) -> i64 {
        let mut next_deadline: i64 = 0;
        let mut i = 0;
        while i < HINT_COUNT {
            let bit = 1u32 << i;
            if (self.active_mask & bit) != 0 {
                let d = self.deadlines_ms[i];
                if d > 0 {
                    if now_ms >= d {
                        self.active_mask &= !bit;
                        self.deadlines_ms[i] = 0;
                    } else if next_deadline == 0 || d < next_deadline {
                        next_deadline = d;
                    }
                }
            }
            i += 1;
        }
        next_deadline
    }

    /// Reconciles active hints against `CeilingState` (Pentas + `mi_thermal_engine`)
    /// and writes only changed `NodeWriteOp`s into `out_ops`. Returns number of ops emitted.
    pub fn reconcile(
        &mut self,
        now_ms: i64,
        ceiling: &CeilingState,
        out_ops: &mut [NodeWriteOp],
    ) -> usize {
        self.expire_hints(now_ms);

        let display_inactive = self.is_active(HintId::DisplayInactive);
        let device_idle = self.is_active(HintId::DeviceIdle);
        let low_power = self.is_active(HintId::LowPower);
        let screen_off_idle = display_inactive || device_idle;

        let interaction = !screen_off_idle && self.is_active(HintId::Interaction);
        let launch = !screen_off_idle && self.is_active(HintId::Launch);
        let cam_low = self.is_active(HintId::CameraStreamingLow);
        let cam_mid = self.is_active(HintId::CameraStreamingMid);
        let cam_high = self.is_active(HintId::CameraStreamingHigh);
        let cam_launch = !device_idle && self.is_active(HintId::CameraLaunch);
        let cam_any = cam_low || cam_mid || cam_high;
        let game = !screen_off_idle
            && (self.is_active(HintId::Game) || self.is_active(HintId::GameLoading));
        let expensive = !screen_off_idle && self.is_active(HintId::ExpensiveRendering);

        // Start with defaults for all 40 nodes.
        let mut desired: [&[u8]; NODE_COUNT] = NODE_DEFAULTS;

        // 0. Screen-off idle (`DISPLAY_INACTIVE` / `DEVICE_IDLE`) and `LOW_POWER`:
        // suppress spurious UI boosts and relax WALT hispeed_freq & rtg_boost_freq
        // so background wakeups stay on efficient frequencies and return to C-states quickly.
        if screen_off_idle && !cam_any && !cam_launch {
            desired[NodeId::Cpu2WaltHispeedFreq as usize] = b"0";
            desired[NodeId::Cpu0WaltRtgBoostFreq as usize] = b"0";
            desired[NodeId::Cpu2WaltRtgBoostFreq as usize] = b"0";
            desired[NodeId::Cpu7WaltRtgBoostFreq as usize] = b"0";
            desired[NodeId::Cpu0WaltHispeedLoad as usize] = b"99";
        } else if low_power && !cam_any && !launch && !interaction && !game {
            desired[NodeId::Cpu2WaltHispeedFreq as usize] = b"787200";
            desired[NodeId::Cpu0WaltRtgBoostFreq as usize] = b"0";
            desired[NodeId::Cpu2WaltRtgBoostFreq as usize] = b"0";
            desired[NodeId::Cpu7WaltRtgBoostFreq as usize] = b"0";
            desired[NodeId::Cpu0WaltHispeedLoad as usize] = b"95";
        }

        // 1. Camera streaming modes (LOW < MID < HIGH).
        if cam_any {
            desired[NodeId::LlccSampleMs as usize] = if cam_high { b"16" } else { b"33" };
            desired[NodeId::LlccIoPercent as usize] = if cam_high { b"150" } else { b"100" };
            desired[NodeId::LlccHystLength as usize] = b"0";
            desired[NodeId::LlccHistMemory as usize] = b"0";
            desired[NodeId::LlccHystTriggerCount as usize] = b"0";
            desired[NodeId::Cpu0WaltPl as usize] = b"0";
            desired[NodeId::Cpu2WaltPl as usize] = b"0";
            desired[NodeId::Cpu0WaltHispeedLoad as usize] = b"99";
            desired[NodeId::WaltSchedUpmigrate as usize] = b"50 85 95";
            desired[NodeId::WaltSchedDownmigrate as usize] = b"10 85 85";
            desired[NodeId::WaltSchedIdleEnough as usize] = b"0";
            desired[NodeId::Cpu2WaltHispeedFreq as usize] = b"787200";
            desired[NodeId::Cpu0CoreCtlMinPartialCpus as usize] = b"1";
            desired[NodeId::Cpu0CoreCtlOfflineDelayMs as usize] = b"20";
            if cam_low && !cam_mid && !cam_high {
                desired[NodeId::Cpu2WaltRtgBoostFreq as usize] = b"633600";
                desired[NodeId::Cpu0WaltRtgBoostFreq as usize] = b"0";
                desired[NodeId::Cpu7WaltRtgBoostFreq as usize] = b"0";
            }
            if cam_mid || cam_high {
                desired[NodeId::Cpu0CoreCtlEnable as usize] = b"0";
                desired[NodeId::Cpu2CoreCtlEnable as usize] = b"0";
                desired[NodeId::Cpu5CoreCtlEnable as usize] = b"0";
            }
        }

        // 2. INTERACTION boost (touch/scroll responsiveness).
        if interaction {
            desired[NodeId::Policy0AdaptiveHigh as usize] = b"1785600";
            desired[NodeId::Policy0AdaptiveLow as usize] = b"1516800";
            desired[NodeId::Policy0AdaptiveLevel1 as usize] = b"1190400";
            desired[NodeId::Policy2AdaptiveHigh as usize] = b"2208000";
            desired[NodeId::Policy2AdaptiveLow as usize] = b"1824000";
            desired[NodeId::Policy2AdaptiveLevel1 as usize] = b"1516800";
            desired[NodeId::Policy5AdaptiveHigh as usize] = b"2208000";
            desired[NodeId::Policy5AdaptiveLow as usize] = b"1824000";
            desired[NodeId::Policy5AdaptiveLevel1 as usize] = b"1516800";
            desired[NodeId::WaltSchedBoost as usize] = b"2";
            desired[NodeId::Cpu0CoreCtlMinCpus as usize] = b"2";
            desired[NodeId::WaltBusyHystEnableCpus as usize] = b"252";
            desired[NodeId::WaltBusyHystNs as usize] = b"39000000";
            desired[NodeId::Cpu0CoreCtlEnable as usize] = b"0";
            desired[NodeId::Cpu5CoreCtlEnable as usize] = b"0";
            desired[NodeId::PropPowerhalInteraction as usize] = b"1";
        }

        // 3. LAUNCH boost (app cold/warm start).
        if launch {
            desired[NodeId::WaltSchedBoost as usize] = b"1";
            desired[NodeId::Policy0AdaptiveHigh as usize] = b"1632000";
            desired[NodeId::Policy0AdaptiveLow as usize] = b"1401600";
            desired[NodeId::Policy0AdaptiveLevel1 as usize] = b"1190400";
            desired[NodeId::Policy2AdaptiveHigh as usize] = b"1632000";
            desired[NodeId::Policy2AdaptiveLow as usize] = b"1286400";
            desired[NodeId::Policy2AdaptiveLevel1 as usize] = b"1056000";
            desired[NodeId::Policy5AdaptiveHigh as usize] = b"1728000";
            desired[NodeId::Policy5AdaptiveLow as usize] = b"1516800";
            desired[NodeId::Policy5AdaptiveLevel1 as usize] = b"1190400";
            desired[NodeId::PropPowerhalInteraction as usize] = b"1";
        }

        // 4. GAME / EXPENSIVE_RENDERING: keep WALT responsive without touching cpufreq ceilings!
        // Spread load across all 7 A720 cores (policy0/2/5) before pushing X4 (policy7)
        // while keeping daily/idle defaults at 95/85 + policy5 parked for battery efficiency.
        if (game || expensive) && !launch && !interaction {
            desired[NodeId::WaltBusyHystEnableCpus as usize] = b"252";
            desired[NodeId::WaltBusyHystNs as usize] = b"39000000";
            desired[NodeId::Cpu5CoreCtlEnable as usize] = b"0";
            desired[NodeId::WaltSchedUpmigrate as usize] = b"80 85 95";
            desired[NodeId::WaltSchedDownmigrate as usize] = b"70 75 85";
        }

        // 5. CAMERA_LAUNCH (highest priority transient latency lock).
        if cam_launch {
            desired[NodeId::CpuDmaLatency as usize] = &CPU_DMA_LATENCY_LOCK_BYTES;
            desired[NodeId::WaltSchedBoost as usize] = b"1";
        }

        // 5b. Event-driven Hardware MPAM NoC BW dynamic boost (/config/platform_mpam/noc_bw).
        // Idle = gear=1 (low power); UI/scroll/blur/cam = gear=3 (high); launch/game = gear=4 (veryhigh).
        let fixed_perf = !screen_off_idle && self.is_active(HintId::FixedPerformance);
        if launch || cam_launch || game || fixed_perf {
            desired[NodeId::NocBwCpu as usize] = b"gear=4";
            desired[NodeId::NocBwGpu as usize] = b"gear=4";
        } else if interaction || expensive || cam_mid || cam_high {
            let gear = if low_power && !cam_mid && !cam_high {
                b"gear=2"
            } else {
                b"gear=3"
            };
            desired[NodeId::NocBwCpu as usize] = gear;
            desired[NodeId::NocBwGpu as usize] = gear;
        } else if cam_low {
            desired[NodeId::NocBwCpu as usize] = b"gear=2";
            desired[NodeId::NocBwGpu as usize] = b"gear=2";
        }

        // 6. Dynamic `msm_performance` cpu_max_freq & cpu_min_freq clamped to Pentas + mi_thermal_engine!
        let mut cpu_max_buf = [0u8; 96];
        let cpu_max_req: [u32; 8] = if launch {
            [
                2_016_000,
                2_016_000,
                3_014_400,
                3_014_400,
                3_014_400,
                2_803_200,
                2_803_200,
                MSM_PERF_UNCAPPED_KHZ,
            ]
        } else if cam_high {
            [
                MSM_PERF_UNCAPPED_KHZ,
                MSM_PERF_UNCAPPED_KHZ,
                3_014_400,
                3_014_400,
                3_014_400,
                MSM_PERF_UNCAPPED_KHZ,
                MSM_PERF_UNCAPPED_KHZ,
                MSM_PERF_UNCAPPED_KHZ,
            ]
        } else if cam_mid {
            [
                MSM_PERF_UNCAPPED_KHZ,
                MSM_PERF_UNCAPPED_KHZ,
                2_016_000,
                2_016_000,
                2_016_000,
                MSM_PERF_UNCAPPED_KHZ,
                MSM_PERF_UNCAPPED_KHZ,
                MSM_PERF_UNCAPPED_KHZ,
            ]
        } else if cam_low {
            [
                MSM_PERF_UNCAPPED_KHZ,
                MSM_PERF_UNCAPPED_KHZ,
                1_056_000,
                1_056_000,
                1_056_000,
                MSM_PERF_UNCAPPED_KHZ,
                MSM_PERF_UNCAPPED_KHZ,
                MSM_PERF_UNCAPPED_KHZ,
            ]
        } else {
            [MSM_PERF_UNCAPPED_KHZ; 8]
        };
        let clamped_max = ceiling.clamp_cpu_max_request(&cpu_max_req);
        let max_len = fmt_msm_perf_freqs(&clamped_max, 0xFF, &mut cpu_max_buf);

        let mut cpu_min_buf = [0u8; 96];
        let cpu_min_req: [u32; 8] = if cam_launch {
            [
                1_632_000, 1_632_000, 1_286_400, 1_286_400, 1_286_400, 2_208_000, 2_208_000,
                1_670_400,
            ]
        } else {
            [0; 8]
        };
        let clamped_min = ceiling.clamp_cpu_min_request(&cpu_min_req);
        let min_len = fmt_msm_perf_freqs(&clamped_min, 0xFF, &mut cpu_min_buf);

        // Emit only changed nodes (using CRC32C comparison).
        let mut emitted = 0usize;
        let mut i = 0usize;
        while i < NODE_COUNT {
            let slice: &[u8] = if i == NodeId::MsmPerfCpuMaxFreq as usize {
                &cpu_max_buf[..max_len]
            } else if i == NodeId::MsmPerfCpuMinFreq as usize {
                &cpu_min_buf[..min_len]
            } else {
                desired[i]
            };

            let h = crc32c(slice);
            if !self.initialized || h != self.last_written_crc[i] {
                if emitted < out_ops.len() {
                    // SAFETY: `i < NODE_COUNT` maps 1:1 to `NodeId` repr(u8).
                    let node_id: NodeId = unsafe { core::mem::transmute(i as u8) };
                    out_ops[emitted] = NodeWriteOp::from_slice(node_id, slice);
                    emitted += 1;
                    self.last_written_crc[i] = h;
                }
            }
            i += 1;
        }
        self.initialized = true;
        emitted
    }
}
