// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Pentas Clock Envelope & `mi_thermal_engine` Ceiling Respect.
//!
//! On SM8735 (`onyx`), `mi_thermal_engine` owns `/sys/devices/system/cpu/cpufreq/policy{0,2,5,7}/scaling_max_freq`
//! and `/sys/class/kgsl/kgsl-3d0/devfreq/max_freq`, enforcing `min(thermal_cap, pentas_user_cap)`.
//! Pentas publishes user ceilings via `persist.sys.mithermal.user_cpu_caps` (comma-separated
//! kHz for slots `[policy0, policy2, policy5, policy7]`) and `persist.sys.mithermal.user_gpu_cap`.
//!
//! Power HAL NEVER writes `scaling_max_freq` or `kgsl/devfreq/max_freq`, and clamps all
//! `msm_performance` frequency requests (`cpu_max_freq` / `cpu_min_freq`) to the active
//! envelope so Power HAL never fights or overwrites Pentas or `mi_thermal_engine`.

use crate::fmt::parse_u32;

/// SM8735 (`onyx`) hardware maximum frequencies (kHz) per cluster:
/// - Cluster 0 (`policy0`, CPUs 0-1, Silver A720): 2016000 kHz
/// - Cluster 1 (`policy2`, CPUs 2-4, Gold A720):   3014400 kHz
/// - Cluster 2 (`policy5`, CPUs 5-6, Gold+ A720):  2803200 kHz
/// - Cluster 3 (`policy7`, CPU  7,   Prime X4):    3206400 kHz (with boost OPPs)
pub const HW_MAX_KHZ: [u32; 4] = [2_016_000, 3_014_400, 2_803_200, 3_206_400];

/// Uncapped sentinel accepted by `/sys/kernel/msm_performance/parameters/cpu_max_freq`.
pub const MSM_PERF_UNCAPPED_KHZ: u32 = 9_999_999;

/// Maps CPU index (0..=7) to SM8735 cluster slot (0..=3).
#[inline]
pub const fn cpu_to_cluster(cpu: usize) -> usize {
    match cpu {
        0 | 1 => 0,
        2 | 3 | 4 => 1,
        5 | 6 => 2,
        _ => 3,
    }
}

/// Live active ceiling state from `mi_thermal_engine` + Pentas Clock Envelope.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CeilingState {
    /// Live `scaling_max_freq` (kHz) per cluster (0 = unknown/uncapped).
    pub sysfs_max_khz: [u32; 4],
    /// Pentas `persist.sys.mithermal.user_cpu_caps` (kHz) per cluster (0 = uncapped).
    pub pentas_cap_khz: [u32; 4],
    /// Live GPU max frequency (Hz) from `kgsl/devfreq/max_freq` or Pentas (0 = uncapped).
    pub gpu_max_hz: u32,
}

impl CeilingState {
    pub const fn uncapped() -> Self {
        Self {
            sysfs_max_khz: [0; 4],
            pentas_cap_khz: [0; 4],
            gpu_max_hz: 0,
        }
    }

    /// Parses Pentas `persist.sys.mithermal.user_cpu_caps` (e.g. `"1785600,2208000,2208000,0"`).
    pub fn parse_pentas_cpu_caps(prop_bytes: &[u8]) -> [u32; 4] {
        let mut caps = [0u32; 4];
        let mut slot = 0usize;
        let mut start = 0usize;
        let mut i = 0usize;
        while i <= prop_bytes.len() && slot < 4 {
            if i == prop_bytes.len() || prop_bytes[i] == b',' {
                if let Some(v) = parse_u32(&prop_bytes[start..i]) {
                    caps[slot] = v;
                }
                slot += 1;
                start = i + 1;
            }
            i += 1;
        }
        caps
    }

    /// Effective ceiling (kHz) for `cluster` (0..=3), returning `0` if uncapped.
    #[inline]
    pub fn effective_cluster_cap_khz(&self, cluster: usize) -> u32 {
        let c = cluster & 3;
        let s = self.sysfs_max_khz[c];
        let p = self.pentas_cap_khz[c];
        match (s > 0, p > 0) {
            (true, true) => {
                if s < p {
                    s
                } else {
                    p
                }
            }
            (true, false) => s,
            (false, true) => p,
            (false, false) => 0,
        }
    }

    /// True if any cluster is currently capped below its hardware max by Pentas or thermal.
    #[inline]
    pub fn is_envelope_active(&self) -> bool {
        let mut c = 0;
        while c < 4 {
            let cap = self.effective_cluster_cap_khz(c);
            if cap > 0 && cap < HW_MAX_KHZ[c] {
                return true;
            }
            c += 1;
        }
        false
    }

    /// Clamps an 8-core `msm_performance` `cpu_max_freq` request against explicit
    /// Pentas user ceilings only (`pentas_cap_khz`).
    ///
    /// IMPORTANT: NEVER clamp `cpu_max_freq` against `sysfs_max_khz` (`scaling_max_freq`).
    /// `mi_thermal_engine` and `msm_performance` hold independent kernel `freq_qos` max
    /// voters (the kernel takes `min()` across voters). Writing `scaling_max_freq` back
    /// into `msm_performance/cpu_max_freq` creates a one-way downward ratchet deadlock
    /// where `mi_thermal_engine` can never raise `scaling_max_freq` after a brief thermal
    /// step because `msm_performance` keeps pinning `policy->max` to the stale low cap.
    pub fn clamp_cpu_max_request(&self, req: &[u32; 8]) -> [u32; 8] {
        let mut out = *req;
        let mut cpu = 0usize;
        while cpu < 8 {
            let cluster = cpu_to_cluster(cpu);
            let pentas_cap = self.pentas_cap_khz[cluster];
            if pentas_cap > 0 && pentas_cap < HW_MAX_KHZ[cluster] && out[cpu] > pentas_cap {
                out[cpu] = pentas_cap;
            }
            cpu += 1;
        }
        out
    }

    /// Clamps an 8-core `msm_performance` `cpu_min_freq` boost request so we NEVER
    /// request a floor higher than the active Pentas or thermal ceiling.
    pub fn clamp_cpu_min_request(&self, req: &[u32; 8]) -> [u32; 8] {
        let mut out = *req;
        let mut cpu = 0usize;
        while cpu < 8 {
            let cluster = cpu_to_cluster(cpu);
            let cap = self.effective_cluster_cap_khz(cluster);
            if cap > 0 && out[cpu] > cap {
                out[cpu] = cap;
            }
            cpu += 1;
        }
        out
    }
}
