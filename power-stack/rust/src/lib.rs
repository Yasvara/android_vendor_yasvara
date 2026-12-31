// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Yasvara SM8735 (`onyx`) `#![no_std]` Rust Power HAL / ADPF / WALT Core (`libyasvara_power_rs`).
//!
//! Zero heap allocation, zero runtime `getauxval`, strictly 0 SVE/SVE2.
//! Uses ARM64 NEON SIMD for batch work-duration statistics & multi-session uclamp
//! aggregation, and ARM64 hardware CRC32C for O(1) hint/mode lookup & write deduplication.

#![cfg_attr(feature = "standalone", no_std)]

pub mod adpf;
pub mod ceiling;
pub mod config;
pub mod fmt;
pub mod modes;
pub mod simd;

use core::ptr;
use core::slice;

use crate::adpf::{AdpfEngine, AdpfVoteResult, WorkDurationFfi};
use crate::ceiling::CeilingState;
use crate::config::ADPF_DEFAULT;
use crate::modes::{lookup_hint_by_name, HintId, ModeEngine, NodeWriteOp, HINT_COUNT};

#[cfg(feature = "standalone")]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo<'_>) -> ! {
    loop {
        core::hint::spin_loop();
    }
}

/// Static single-instance engines (synchronized by the thin C++ AIDL mutexes).
static mut ADPF: AdpfEngine = AdpfEngine::new();
static mut MODES: ModeEngine = ModeEngine::new();
static mut CEILING: CeilingState = CeilingState::uncapped();

#[no_mangle]
pub unsafe extern "C" fn yas_power_init() {
    *ptr::addr_of_mut!(ADPF) = AdpfEngine::new();
    *ptr::addr_of_mut!(MODES) = ModeEngine::new();
    *ptr::addr_of_mut!(CEILING) = CeilingState::uncapped();
    adpf::reset_mode_flags();
}

#[no_mangle]
pub unsafe extern "C" fn yas_power_preferred_rate_ns() -> i64 {
    ADPF_DEFAULT.reporting_rate_limit_ns
}

/// Updates live sysfs `scaling_max_freq` ceilings (kHz) and Pentas `user_cpu_caps` prop string.
#[no_mangle]
pub unsafe extern "C" fn yas_power_update_ceilings(
    sysfs_max_4: *const u32,
    pentas_caps_ptr: *const u8,
    pentas_caps_len: usize,
    gpu_max_hz: u32,
) {
    let c = &mut *ptr::addr_of_mut!(CEILING);
    if !sysfs_max_4.is_null() {
        let s = slice::from_raw_parts(sysfs_max_4, 4);
        c.sysfs_max_khz = [s[0], s[1], s[2], s[3]];
    }
    if !pentas_caps_ptr.is_null() && pentas_caps_len > 0 {
        let prop = slice::from_raw_parts(pentas_caps_ptr, pentas_caps_len);
        c.pentas_cap_khz = CeilingState::parse_pentas_cpu_caps(prop);
    } else {
        c.pentas_cap_khz = [0; 4];
    }
    c.gpu_max_hz = gpu_max_hz;
}

/// Looks up a `HintId` from an ASCII string using hardware CRC32C. Returns `-1` if unknown.
#[no_mangle]
pub unsafe extern "C" fn yas_power_lookup_hint(name: *const u8, len: usize) -> i32 {
    if name.is_null() || len == 0 {
        return -1;
    }
    let s = slice::from_raw_parts(name, len);
    match lookup_hint_by_name(s) {
        Some(id) => id as i32,
        None => -1,
    }
}

/// Sets a mode or boost hint by `HintId` (0..HINT_COUNT) and reconciles changed sysfs writes.
/// Returns the number of `NodeWriteOp`s written to `out_ops`.
#[no_mangle]
pub unsafe extern "C" fn yas_power_set_hint(
    hint_id: u8,
    enabled: u8,
    duration_ms: i32,
    now_ms: i64,
    out_ops: *mut NodeWriteOp,
    out_cap: usize,
    out_next_deadline_ms: *mut i64,
) -> usize {
    if (hint_id as usize) >= HINT_COUNT {
        return 0;
    }
    let id: HintId = core::mem::transmute(hint_id);
    let m = &mut *ptr::addr_of_mut!(MODES);
    let c = &*ptr::addr_of!(CEILING);

    m.set_hint(id, enabled != 0, duration_ms, now_ms);
    if id == HintId::Game {
        adpf::set_game_mode(enabled != 0);
    } else if id == HintId::LowPower {
        adpf::set_low_power(enabled != 0);
    }

    let emitted = if !out_ops.is_null() && out_cap > 0 {
        m.reconcile(now_ms, c, slice::from_raw_parts_mut(out_ops, out_cap))
    } else {
        0
    };
    if !out_next_deadline_ms.is_null() {
        *out_next_deadline_ms = m.expire_hints(now_ms);
    }
    emitted
}

/// Reconciles expired hints at `now_ms` and emits any sysfs restores.
#[no_mangle]
pub unsafe extern "C" fn yas_power_tick(
    now_ms: i64,
    out_ops: *mut NodeWriteOp,
    out_cap: usize,
    out_next_deadline_ms: *mut i64,
) -> usize {
    let m = &mut *ptr::addr_of_mut!(MODES);
    let c = &*ptr::addr_of!(CEILING);
    let emitted = if !out_ops.is_null() && out_cap > 0 {
        m.reconcile(now_ms, c, slice::from_raw_parts_mut(out_ops, out_cap))
    } else {
        0
    };
    if !out_next_deadline_ms.is_null() {
        *out_next_deadline_ms = m.expire_hints(now_ms);
    }
    emitted
}

#[no_mangle]
pub unsafe extern "C" fn yas_power_active_mode_mask() -> u32 {
    (*ptr::addr_of!(MODES)).active_mask()
}

// ── ADPF Session FFI ────────────────────────────────────────────────────────

#[no_mangle]
pub unsafe extern "C" fn yas_adpf_create_session(
    tag: u8,
    target_ns: i64,
    now_ns: i64,
    out_vote: *mut AdpfVoteResult,
) -> i32 {
    let (handle, vote) = (*ptr::addr_of_mut!(ADPF)).create_session(tag, target_ns, now_ns);
    if !out_vote.is_null() {
        *out_vote = vote;
    }
    handle
}

#[no_mangle]
pub unsafe extern "C" fn yas_adpf_close_session(handle: i32) -> u8 {
    if (*ptr::addr_of_mut!(ADPF)).close_session(handle) {
        1
    } else {
        0
    }
}

#[no_mangle]
pub unsafe extern "C" fn yas_adpf_pause_session(handle: i32) -> u8 {
    if (*ptr::addr_of_mut!(ADPF)).pause_session(handle) {
        1
    } else {
        0
    }
}

#[no_mangle]
pub unsafe extern "C" fn yas_adpf_resume_session(
    handle: i32,
    now_ns: i64,
    out_vote: *mut AdpfVoteResult,
) -> u8 {
    let vote = (*ptr::addr_of_mut!(ADPF)).resume_session(handle, now_ns);
    if !out_vote.is_null() {
        *out_vote = vote;
    }
    vote.valid
}

#[no_mangle]
pub unsafe extern "C" fn yas_adpf_update_target(handle: i32, target_ns: i64) -> u8 {
    if (*ptr::addr_of_mut!(ADPF)).update_target_duration(handle, target_ns) {
        1
    } else {
        0
    }
}

#[no_mangle]
pub unsafe extern "C" fn yas_adpf_report_actual(
    handle: i32,
    durations: *const WorkDurationFfi,
    count: usize,
    now_ns: i64,
    out_vote: *mut AdpfVoteResult,
) -> u8 {
    if durations.is_null() || count == 0 {
        return 0;
    }
    let slice = slice::from_raw_parts(durations, count);
    let vote = (*ptr::addr_of_mut!(ADPF)).report_actual_durations(handle, slice, now_ns);
    if !out_vote.is_null() {
        *out_vote = vote;
    }
    vote.valid
}

#[no_mangle]
pub unsafe extern "C" fn yas_adpf_send_hint(
    handle: i32,
    hint: u8,
    now_ns: i64,
    out_vote: *mut AdpfVoteResult,
) -> u8 {
    let vote = (*ptr::addr_of_mut!(ADPF)).send_hint(handle, hint, now_ns);
    if !out_vote.is_null() {
        *out_vote = vote;
    }
    vote.valid
}

#[no_mangle]
pub unsafe extern "C" fn yas_adpf_aggregate_handles(
    handles: *const i32,
    count: usize,
    now_ns: i64,
    out_min: *mut u16,
    out_max: *mut u16,
) {
    let (mn, mx) = if handles.is_null() || count == 0 {
        (0, adpf::UCLAMP_MAX)
    } else {
        (*ptr::addr_of!(ADPF)).aggregate_handles(slice::from_raw_parts(handles, count), now_ns)
    };
    if !out_min.is_null() {
        *out_min = mn;
    }
    if !out_max.is_null() {
        *out_max = mx;
    }
}

#[no_mangle]
pub unsafe extern "C" fn yas_adpf_expire_stale(
    now_ns: i64,
    out_next_deadline_ns: *mut i64,
) -> u64 {
    let (mask, next_ns) = (*ptr::addr_of_mut!(ADPF)).expire_stale_sessions(now_ns);
    if !out_next_deadline_ns.is_null() {
        *out_next_deadline_ns = next_ns;
    }
    mask
}

#[no_mangle]
pub unsafe extern "C" fn yas_adpf_active_count() -> u32 {
    (*ptr::addr_of!(ADPF)).active_session_count()
}

/// Formats an unsigned 32-bit integer into `buf` (zero-alloc stack helper for C++).
#[no_mangle]
pub unsafe extern "C" fn yas_power_fmt_u32(val: u32, buf: *mut u8, cap: usize) -> usize {
    if buf.is_null() || cap == 0 {
        return 0;
    }
    fmt::fmt_u32(val, slice::from_raw_parts_mut(buf, cap))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ceiling::HW_MAX_KHZ;
    use crate::config::{NodeId, NODE_COUNT};
    use crate::fmt::{fmt_i32, fmt_msm_perf_freqs, fmt_u32, parse_u32};
    use crate::simd::{aggregate_uclamp_u16, crc32c, crc32c_const, ring_stats_i32};

    #[test]
    fn test_crc32c_known_vector_and_hint_lookup() {
        // RFC 3720 / Castagnoli standard test vector: "123456789" -> 0xE3069283
        assert_eq!(crc32c(b"123456789"), 0xE306_9283);
        assert_eq!(crc32c_const(b"123456789"), 0xE306_9283);
        assert_eq!(lookup_hint_by_name(b"INTERACTION"), Some(HintId::Interaction));
        assert_eq!(lookup_hint_by_name(b"LAUNCH"), Some(HintId::Launch));
        assert_eq!(lookup_hint_by_name(b"CAMERA_STREAMING_HIGH"), Some(HintId::CameraStreamingHigh));
        assert_eq!(lookup_hint_by_name(b"DOUBLE_TAP_TO_WAKE"), Some(HintId::DoubleTapToWake));
        assert_eq!(lookup_hint_by_name(b"UNKNOWN_HINT"), None);
    }

    #[test]
    fn test_ring_stats_and_uclamp_aggregation() {
        let samples = [8000, 8200, 12500, 7900, 15000, 8100, 13000, 8050, 9000];
        let stats = ring_stats_i32(&samples, 10000);
        assert_eq!(stats.count, 9);
        assert_eq!(stats.max_us, 15000);
        assert_eq!(stats.missed_cycles, 3);
        assert_eq!(stats.sum_us, 89_750);

        let mins = [100u16, 240, 0, 512, 320, 0, 128, 400, 200];
        let maxs = [1024u16, 1024, 1024, 800, 1024, 1024, 1024, 900, 1024];
        let (agg_min, agg_max) = aggregate_uclamp_u16(&mins, &maxs);
        assert_eq!(agg_min, 512);
        assert_eq!(agg_max, 800);
    }

    #[test]
    fn test_adpf_pid_overtime_and_heuristic_boost() {
        let mut eng = AdpfEngine::new();
        let target_ns = 8_333_333; // 120 FPS
        let (h, init_vote) = eng.create_session(1, target_ns, 1_000_000);
        assert_eq!(h, 0);
        assert_eq!(init_vote.valid, 1);
        assert_eq!(init_vote.uclamp_min, 240); // load_reset initial boost

        // Feed 5 janky frames (> 1.15x target = 9.58ms) to trigger SEVERE heuristic boost.
        let mut last_vote = init_vote;
        for f in 0..5 {
            let wd = [WorkDurationFfi {
                timestamp_ns: (f + 1) * 8_333_333,
                duration_ns: 14_000_000, // 14ms overtime
                cpu_duration_ns: 14_000_000,
                gpu_duration_ns: 0,
            }];
            last_vote = eng.report_actual_durations(h, &wd, (f + 2) * 8_333_333);
        }
        assert_eq!(last_vote.janky_level, 2); // Severe
        assert!(last_vote.uclamp_min >= 420); // >= ADPF_SF severe floor (420)
        assert!(last_vote.uclamp_min <= 860); // <= ADPF_SF severe ceiling (860)

        // Expire stale session after > 10 * target_ns
        let (mask, next_ns) = eng.expire_stale_sessions(1_000_000_000);
        assert_eq!(mask, 1u64 << 0);
        assert_eq!(next_ns, 0);
    }

    #[test]
    fn test_cpu_dma_latency_binary_s32_lock_and_release() {
        use crate::config::{CPU_DMA_LATENCY_DEFAULT_US, CPU_DMA_LATENCY_LOCK_US};

        let mut modes = ModeEngine::new();
        let ceiling = CeilingState::uncapped();
        let mut ops = [NodeWriteOp::empty(); NODE_COUNT];

        let n0 = modes.reconcile(0, &ceiling, &mut ops);
        let init_op = ops[..n0]
            .iter()
            .find(|op| op.node_id == NodeId::CpuDmaLatency as u8)
            .expect("CpuDmaLatency emitted on init");
        assert_eq!(init_op.len, 4);
        assert_eq!(
            i32::from_ne_bytes(init_op.payload[..4].try_into().unwrap()),
            CPU_DMA_LATENCY_DEFAULT_US
        );

        modes.set_hint(HintId::CameraLaunch, true, 1000, 100);
        let n1 = modes.reconcile(100, &ceiling, &mut ops);
        let lock_op = ops[..n1]
            .iter()
            .find(|op| op.node_id == NodeId::CpuDmaLatency as u8)
            .expect("CpuDmaLatency emitted on CAMERA_LAUNCH");
        assert_eq!(lock_op.len, 4);
        assert_eq!(
            i32::from_ne_bytes(lock_op.payload[..4].try_into().unwrap()),
            CPU_DMA_LATENCY_LOCK_US
        );

        let n2 = modes.reconcile(1200, &ceiling, &mut ops);
        let release_op = ops[..n2]
            .iter()
            .find(|op| op.node_id == NodeId::CpuDmaLatency as u8)
            .expect("CpuDmaLatency emitted on CAMERA_LAUNCH expiry");
        assert_eq!(release_op.len, 4);
        assert_eq!(
            i32::from_ne_bytes(release_op.payload[..4].try_into().unwrap()),
            CPU_DMA_LATENCY_DEFAULT_US
        );
    }

    #[test]
    fn test_pentas_and_thermal_ceiling_respect() {
        let caps = CeilingState::parse_pentas_cpu_caps(b"1632000,2208000,2073600,1785600");
        assert_eq!(caps, [1_632_000, 2_208_000, 2_073_600, 1_785_600]);

        let mut ceiling = CeilingState::uncapped();
        ceiling.sysfs_max_khz = [2_016_000, 1_824_000, 1_824_000, 1_785_600];
        ceiling.pentas_cap_khz = caps;
        assert!(ceiling.is_envelope_active());
        // Effective cap = min(sysfs, pentas) per cluster:
        assert_eq!(ceiling.effective_cluster_cap_khz(0), 1_632_000); // Pentas wins
        assert_eq!(ceiling.effective_cluster_cap_khz(1), 1_824_000); // Thermal wins
        assert_eq!(ceiling.effective_cluster_cap_khz(2), 1_824_000); // Thermal wins
        assert_eq!(ceiling.effective_cluster_cap_khz(3), 1_785_600); // Equal

        // Verify LAUNCH + CAMERA_LAUNCH never exceed active envelope!
        let mut modes = ModeEngine::new();
        let mut ops = [NodeWriteOp::empty(); NODE_COUNT];
        modes.set_hint(HintId::CameraLaunch, true, 1000, 100);
        let n = modes.reconcile(100, &ceiling, &mut ops);
        assert!(n > 0);

        // Find MsmPerfCpuMinFreq write and ensure Gold+ (cores 5,6) was clamped from 2208000 -> 1824000
        let min_op = ops[..n]
            .iter()
            .find(|op| op.node_id == NodeId::MsmPerfCpuMinFreq as u8)
            .expect("cpu_min_freq emitted");
        let s = core::str::from_utf8(&min_op.payload[..min_op.len as usize]).unwrap();
        assert_eq!(
            s,
            "0:1632000 1:1632000 2:1286400 3:1286400 4:1286400 5:1824000 6:1824000 7:1670400"
        );
        // Hardware max sanity
        assert_eq!(HW_MAX_KHZ[1], 3_014_400);
        assert_eq!(HW_MAX_KHZ[3], 3_206_400);

        // Regression test: sysfs thermal cap (scaling_max_freq) must NEVER be latched into
        // msm_performance/cpu_max_freq, otherwise its freq_qos max vote creates a permanent
        // one-way downward ratchet that prevents mi_thermal_engine from ever uncapping CPU.
        let mut thermal_only = CeilingState::uncapped();
        thermal_only.sysfs_max_khz = [1_075_200, 787_200, 787_200, 787_200];
        let max_req = [crate::ceiling::MSM_PERF_UNCAPPED_KHZ; 8];
        assert_eq!(
            thermal_only.clamp_cpu_max_request(&max_req),
            [crate::ceiling::MSM_PERF_UNCAPPED_KHZ; 8]
        );
        // Pentas user cap IS still respected on cpu_max_freq when explicitly configured.
        thermal_only.pentas_cap_khz = [0, 2_208_000, 0, 0];
        let clamped = thermal_only.clamp_cpu_max_request(&max_req);
        assert_eq!(clamped[0], crate::ceiling::MSM_PERF_UNCAPPED_KHZ);
        assert_eq!(clamped[2], 2_208_000);
        assert_eq!(clamped[7], crate::ceiling::MSM_PERF_UNCAPPED_KHZ);
    }

    #[test]
    fn test_integer_and_msm_perf_formatting() {
        let mut buf = [0u8; 32];
        assert_eq!(fmt_u32(0, &mut buf), 1);
        assert_eq!(&buf[..1], b"0");
        let n = fmt_u32(1_785_600, &mut buf);
        assert_eq!(&buf[..n], b"1785600");
        let m = fmt_i32(-120, &mut buf);
        assert_eq!(&buf[..m], b"-120");
        assert_eq!(parse_u32(b"  2016000\n"), Some(2_016_000));

        let mut fbuf = [0u8; 96];
        let flen = fmt_msm_perf_freqs(&[100, 200, 300, 400, 500, 600, 700, 800], 0b0000_0101, &mut fbuf);
        assert_eq!(&fbuf[..flen], b"0:100 2:300");
    }

    #[test]
    fn test_sustained_performance_suppresses_boosts_and_dedup() {
        let mut modes = ModeEngine::new();
        let ceiling = CeilingState::uncapped();
        let mut ops = [NodeWriteOp::empty(); NODE_COUNT];

        // Initial reconcile writes defaults
        let n0 = modes.reconcile(0, &ceiling, &mut ops);
        assert_eq!(n0, NODE_COUNT);

        // Repeated reconcile with no change emits 0 writes (CRC32C dedup)
        let n1 = modes.reconcile(10, &ceiling, &mut ops);
        assert_eq!(n1, 0);

        // Enable SUSTAINED_PERFORMANCE -> LAUNCH should be suppressed
        modes.set_hint(HintId::SustainedPerformance, true, 0, 20);
        modes.set_hint(HintId::Launch, true, 2000, 20);
        assert!(!modes.is_active(HintId::Launch));
    }

    #[test]
    fn test_camera_launch_duration_clamped_and_idle_modes_relax_walt() {
        use crate::config::{CPU_DMA_LATENCY_DEFAULT_US, CPU_DMA_LATENCY_LOCK_US};

        let mut modes = ModeEngine::new();
        let ceiling = CeilingState::uncapped();
        let mut ops = [NodeWriteOp::empty(); NODE_COUNT];
        let _ = modes.reconcile(0, &ceiling, &mut ops);

        // Unbounded duration (999_999 ms) must clamp to <= 5000 ms.
        modes.set_hint(HintId::CameraLaunch, true, 999_999, 100);
        let n1 = modes.reconcile(100, &ceiling, &mut ops);
        let lock_op = ops[..n1]
            .iter()
            .find(|op| op.node_id == NodeId::CpuDmaLatency as u8)
            .expect("CpuDmaLatency locked");
        assert_eq!(
            i32::from_ne_bytes(lock_op.payload[..4].try_into().unwrap()),
            CPU_DMA_LATENCY_LOCK_US
        );
        // Must expire at 100 + 5000 = 5100 ms, not remain locked forever.
        let n2 = modes.reconcile(5100, &ceiling, &mut ops);
        let rel_op = ops[..n2]
            .iter()
            .find(|op| op.node_id == NodeId::CpuDmaLatency as u8)
            .expect("CpuDmaLatency released after clamped 5000ms");
        assert_eq!(
            i32::from_ne_bytes(rel_op.payload[..4].try_into().unwrap()),
            CPU_DMA_LATENCY_DEFAULT_US
        );

        // duration == 0 on CAMERA_LAUNCH must default to 1000 ms (never indefinite).
        modes.set_hint(HintId::CameraLaunch, true, 0, 6000);
        let _ = modes.reconcile(6000, &ceiling, &mut ops);
        assert!(modes.is_active(HintId::CameraLaunch));
        let _ = modes.reconcile(7000, &ceiling, &mut ops);
        assert!(!modes.is_active(HintId::CameraLaunch));

        // DISPLAY_INACTIVE suppresses INTERACTION boost and relaxes hispeed/rtg_boost_freq to 0.
        modes.set_hint(HintId::Interaction, true, 1000, 8000);
        modes.set_hint(HintId::DisplayInactive, true, 0, 8000);
        let n3 = modes.reconcile(8000, &ceiling, &mut ops);
        let find_str = |ops: &[NodeWriteOp], id: NodeId| -> Option<String> {
            ops.iter()
                .find(|op| op.node_id == id as u8)
                .map(|op| core::str::from_utf8(&op.payload[..op.len as usize]).unwrap().to_string())
        };
        assert_eq!(find_str(&ops[..n3], NodeId::Cpu2WaltHispeedFreq).as_deref(), Some("0"));
        assert_eq!(find_str(&ops[..n3], NodeId::Cpu0WaltRtgBoostFreq).as_deref(), Some("0"));
        assert_eq!(find_str(&ops[..n3], NodeId::Cpu2WaltRtgBoostFreq).as_deref(), Some("0"));
        assert_eq!(find_str(&ops[..n3], NodeId::WaltSchedBoost), None); // still default "0"

        // Clearing DISPLAY_INACTIVE restores defaults; LOW_POWER relaxes to 787200 / 0.
        modes.set_hint(HintId::DisplayInactive, false, 0, 9500);
        modes.set_hint(HintId::LowPower, true, 0, 9500);
        let n4 = modes.reconcile(9500, &ceiling, &mut ops);
        assert_eq!(find_str(&ops[..n4], NodeId::Cpu2WaltHispeedFreq).as_deref(), Some("787200"));
        assert_eq!(find_str(&ops[..n4], NodeId::Cpu0WaltRtgBoostFreq), None); // remains "0"
    }
}
