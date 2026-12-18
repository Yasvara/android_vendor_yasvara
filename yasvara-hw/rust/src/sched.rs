// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Runtime CPU topology discovery from cpufreq sysfs, thread affinity, and uclamp wrappers.

use alloc::vec::Vec;

/// Dynamic performance tier assigned from observed `cpuinfo_max_freq` clusters.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CoreTier {
    Little = 0,
    Mid = 1,
    Big = 2,
    Prime = 3,
}

/// A single cpufreq policy cluster discovered from sysfs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyCluster {
    pub policy_id: u32,
    pub cpus: Vec<u32>,
    pub max_freq_khz: u32,
    pub tier: CoreTier,
}

/// Runtime CPU topology discovered dynamically without hardcoded policy numbers.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CpuTopology {
    pub clusters: Vec<PolicyCluster>,
}

/// Linux `struct sched_attr` (`<linux/sched/types.h>`, 56 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SchedAttr {
    pub size: u32,
    pub sched_policy: u32,
    pub sched_flags: u64,
    pub sched_nice: i32,
    pub sched_priority: u32,
    pub sched_runtime: u64,
    pub sched_deadline: u64,
    pub sched_period: u64,
    pub sched_util_min: u32,
    pub sched_util_max: u32,
}

pub const SCHED_FLAG_KEEP_POLICY: u64 = 0x08;
pub const SCHED_FLAG_KEEP_PARAMS: u64 = 0x10;
pub const SCHED_FLAG_UTIL_CLAMP_MIN: u64 = 0x20;
pub const SCHED_FLAG_UTIL_CLAMP_MAX: u64 = 0x40;
pub const UCLAMP_MAX_VALUE: u32 = 1024;

/// Parses a Linux cpulist string (e.g. `"0-3"`, `"0,2,4-6\n"`, `"7"`) into sorted unique CPU IDs.
pub fn parse_cpu_list(text: &str) -> Vec<u32> {
    let mut cpus = Vec::new();
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return cpus;
    }
    for part in trimmed.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        if let Some((start_s, end_s)) = part.split_once('-') {
            if let (Ok(start), Ok(end)) = (start_s.trim().parse::<u32>(), end_s.trim().parse::<u32>()) {
                if start <= end && (end - start) <= 1024 {
                    for cpu in start..=end {
                        cpus.push(cpu);
                    }
                }
            }
        } else if let Ok(cpu) = part.parse::<u32>() {
            cpus.push(cpu);
        }
    }
    cpus.sort_unstable();
    cpus.dedup();
    cpus
}

/// Parses an ASCII unsigned integer from a sysfs file (e.g. `"3206400\n"`).
pub fn parse_sysfs_u32(text: &str) -> Option<u32> {
    text.trim().parse::<u32>().ok()
}

/// Classifies raw `(policy_id, cpus, max_freq_khz)` tuples into Little / Mid / Big / Prime tiers.
///
/// Classification is driven purely by distinct `max_freq_khz` frequencies:
/// - 1 distinct frequency  -> `[Big]` (homogeneous SMP)
/// - 2 distinct frequencies -> `[Little, Big]`
/// - 3 distinct frequencies -> `[Little, Big, Prime]`
/// - 4+ distinct frequencies -> lowest=`Little`, highest=`Prime`, second-highest=`Big`, middle=`Mid`
pub fn classify_clusters(raw: Vec<(u32, Vec<u32>, u32)>) -> CpuTopology {
    let mut freqs: Vec<u32> = raw
        .iter()
        .filter(|(_, cpus, freq)| !cpus.is_empty() && *freq > 0)
        .map(|(_, _, freq)| *freq)
        .collect();
    freqs.sort_unstable();
    freqs.dedup();

    let mut clusters: Vec<PolicyCluster> = raw
        .into_iter()
        .filter(|(_, cpus, freq)| !cpus.is_empty() && *freq > 0)
        .map(|(policy_id, mut cpus, max_freq_khz)| {
            cpus.sort_unstable();
            cpus.dedup();
            let tier = assign_tier(max_freq_khz, &freqs);
            PolicyCluster {
                policy_id,
                cpus,
                max_freq_khz,
                tier,
            }
        })
        .collect();

    clusters.sort_by_key(|c| (c.max_freq_khz, c.policy_id));
    CpuTopology { clusters }
}

fn assign_tier(freq: u32, sorted_unique_freqs: &[u32]) -> CoreTier {
    let n = sorted_unique_freqs.len();
    let idx = sorted_unique_freqs
        .iter()
        .position(|&f| f == freq)
        .unwrap_or(0);
    match n {
        0 | 1 => CoreTier::Big,
        2 => {
            if idx == 0 {
                CoreTier::Little
            } else {
                CoreTier::Big
            }
        }
        3 => match idx {
            0 => CoreTier::Little,
            1 => CoreTier::Big,
            _ => CoreTier::Prime,
        },
        _ => {
            if idx == 0 {
                CoreTier::Little
            } else if idx + 1 == n {
                CoreTier::Prime
            } else if idx + 2 == n {
                CoreTier::Big
            } else {
                CoreTier::Mid
            }
        }
    }
}

impl CpuTopology {
    /// Returns all CPU IDs matching `tier`.
    pub fn cpus_for_tier(&self, tier: CoreTier) -> Vec<u32> {
        let mut out = Vec::new();
        for cluster in &self.clusters {
            if cluster.tier == tier {
                out.extend_from_slice(&cluster.cpus);
            }
        }
        out.sort_unstable();
        out.dedup();
        out
    }

    /// Returns all CPU IDs whose tier is `>= min_tier`.
    pub fn cpus_at_least(&self, min_tier: CoreTier) -> Vec<u32> {
        let mut out = Vec::new();
        for cluster in &self.clusters {
            if cluster.tier >= min_tier {
                out.extend_from_slice(&cluster.cpus);
            }
        }
        out.sort_unstable();
        out.dedup();
        out
    }

    /// Returns all Prime-tier CPUs (or the highest-frequency cluster if no Prime tier exists).
    pub fn prime_cpus(&self) -> Vec<u32> {
        let prime = self.cpus_for_tier(CoreTier::Prime);
        if !prime.is_empty() {
            return prime;
        }
        self.clusters
            .last()
            .map(|c| c.cpus.clone())
            .unwrap_or_default()
    }

    /// Returns all Big and Prime CPUs combined.
    pub fn big_and_prime_cpus(&self) -> Vec<u32> {
        self.cpus_at_least(CoreTier::Big)
    }

    /// Returns all Little-tier CPUs.
    pub fn little_cpus(&self) -> Vec<u32> {
        self.cpus_for_tier(CoreTier::Little)
    }

    /// Total number of CPUs represented across all discovered clusters.
    pub fn total_cpus(&self) -> usize {
        self.clusters.iter().map(|c| c.cpus.len()).sum()
    }

    /// Discovers CPU topology at runtime from `/sys/devices/system/cpu/cpufreq/policy*`.
    pub fn discover() -> Self {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            linux_sched::discover_sysfs_topology()
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            Self::default()
        }
    }
}

/// Builds a `SchedAttr` payload for `uclamp_min` / `uclamp_max` updates (clamped to `0..=1024`).
#[inline]
pub fn build_uclamp_attr(uclamp_min: Option<u32>, uclamp_max: Option<u32>) -> SchedAttr {
    let mut flags = SCHED_FLAG_KEEP_POLICY | SCHED_FLAG_KEEP_PARAMS;
    let min_val = match uclamp_min {
        Some(v) => {
            flags |= SCHED_FLAG_UTIL_CLAMP_MIN;
            v.min(UCLAMP_MAX_VALUE)
        }
        None => 0,
    };
    let max_val = match uclamp_max {
        Some(v) => {
            flags |= SCHED_FLAG_UTIL_CLAMP_MAX;
            v.min(UCLAMP_MAX_VALUE)
        }
        None => UCLAMP_MAX_VALUE,
    };
    SchedAttr {
        size: core::mem::size_of::<SchedAttr>() as u32,
        sched_policy: 0,
        sched_flags: flags,
        sched_nice: 0,
        sched_priority: 0,
        sched_runtime: 0,
        sched_deadline: 0,
        sched_period: 0,
        sched_util_min: min_val,
        sched_util_max: max_val,
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod linux_sched {
    use super::*;
    use core::ffi::{c_char, c_int, c_void};
    #[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
    use core::ffi::c_long;

    const O_RDONLY: c_int = 0;

    #[cfg(target_arch = "aarch64")]
    const SYS_SCHED_SETAFFINITY: c_long = 122;
    #[cfg(target_arch = "x86_64")]
    const SYS_SCHED_SETAFFINITY: c_long = 203;

    #[cfg(target_arch = "aarch64")]
    const SYS_SCHED_SETATTR: c_long = 274;
    #[cfg(target_arch = "x86_64")]
    const SYS_SCHED_SETATTR: c_long = 314;

    extern "C" {
        fn open(path: *const c_char, oflag: c_int, ...) -> c_int;
        fn read(fd: c_int, buf: *mut c_void, count: usize) -> isize;
        fn close(fd: c_int) -> c_int;
        #[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
        fn syscall(num: c_long, ...) -> c_long;
        #[cfg(all(target_os = "android", any(target_arch = "aarch64", target_arch = "x86_64")))]
        fn __errno() -> *mut c_int;
        #[cfg(all(target_os = "linux", not(target_os = "android"), any(target_arch = "aarch64", target_arch = "x86_64")))]
        fn __errno_location() -> *mut c_int;
    }

    #[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
    #[inline]
    fn last_errno() -> i32 {
        // SAFETY: Standard thread-local errno accessor on Linux/Bionic.
        unsafe {
            #[cfg(target_os = "android")]
            {
                *__errno()
            }
            #[cfg(all(target_os = "linux", not(target_os = "android")))]
            {
                *__errno_location()
            }
        }
    }

    fn read_small_sysfs_file(path: &[u8], buf: &mut [u8]) -> Option<usize> {
        // `path` must be NUL-terminated.
        if path.last() != Some(&0) {
            return None;
        }
        // SAFETY: `path` is NUL-terminated and valid for the duration of `open`.
        let fd = unsafe { open(path.as_ptr().cast::<c_char>(), O_RDONLY) };
        if fd < 0 {
            return None;
        }
        // SAFETY: `buf` is a valid writable slice and `fd` is a valid open descriptor.
        let n = unsafe { read(fd, buf.as_mut_ptr().cast::<c_void>(), buf.len()) };
        // SAFETY: Closing our own file descriptor.
        unsafe {
            close(fd);
        }
        if n <= 0 {
            None
        } else {
            Some(n as usize)
        }
    }

    fn format_policy_path(policy_id: u32, leaf: &[u8], out: &mut [u8; 96]) -> usize {
        const PREFIX: &[u8] = b"/sys/devices/system/cpu/cpufreq/policy";
        let mut pos = 0;
        out[pos..pos + PREFIX.len()].copy_from_slice(PREFIX);
        pos += PREFIX.len();

        let mut digits = [0u8; 10];
        let mut dlen = 0usize;
        let mut v = policy_id;
        if v == 0 {
            digits[0] = b'0';
            dlen = 1;
        } else {
            while v > 0 {
                digits[dlen] = b'0' + (v % 10) as u8;
                v /= 10;
                dlen += 1;
            }
            digits[..dlen].reverse();
        }
        out[pos..pos + dlen].copy_from_slice(&digits[..dlen]);
        pos += dlen;

        out[pos] = b'/';
        pos += 1;
        out[pos..pos + leaf.len()].copy_from_slice(leaf);
        pos += leaf.len();
        out[pos] = 0;
        pos + 1
    }

    pub fn discover_sysfs_topology() -> CpuTopology {
        let mut raw = Vec::new();
        let mut path_buf = [0u8; 96];
        let mut text_buf = [0u8; 256];

        for policy_id in 0u32..128 {
            let plen = format_policy_path(policy_id, b"affected_cpus", &mut path_buf);
            let Some(n_cpus) = read_small_sysfs_file(&path_buf[..plen], &mut text_buf) else {
                continue;
            };
            let cpus = match core::str::from_utf8(&text_buf[..n_cpus]) {
                Ok(s) => parse_cpu_list(s),
                Err(_) => continue,
            };
            if cpus.is_empty() {
                continue;
            }

            let flen = format_policy_path(policy_id, b"cpuinfo_max_freq", &mut path_buf);
            let Some(n_freq) = read_small_sysfs_file(&path_buf[..flen], &mut text_buf) else {
                continue;
            };
            let max_freq = match core::str::from_utf8(&text_buf[..n_freq]).ok().and_then(parse_sysfs_u32) {
                Some(f) if f > 0 => f,
                _ => continue,
            };

            raw.push((policy_id, cpus, max_freq));
        }

        classify_clusters(raw)
    }

    /// Pins thread `tid` (`0` = current thread) to the given CPU list via `sched_setaffinity(2)`.
    #[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
    pub fn set_thread_affinity(tid: i32, cpus: &[u32]) -> Result<(), i32> {
        if cpus.is_empty() {
            return Err(22); // EINVAL
        }
        let mut mask = [0usize; 16]; // 1024 CPUs on 64-bit
        let bits_per_word = usize::BITS as usize;
        let mut any_set = false;
        for &cpu in cpus {
            let idx = (cpu as usize) / bits_per_word;
            let bit = (cpu as usize) % bits_per_word;
            if idx < mask.len() {
                mask[idx] |= 1usize << bit;
                any_set = true;
            }
        }
        if !any_set {
            return Err(22); // EINVAL
        }
        // SAFETY: `mask` is a valid aligned `cpu_set_t` buffer of size `size_of_val(&mask)`.
        let rc = unsafe {
            syscall(
                SYS_SCHED_SETAFFINITY,
                tid as c_long,
                core::mem::size_of_val(&mask),
                mask.as_ptr(),
            )
        };
        if rc < 0 {
            Err(last_errno())
        } else {
            Ok(())
        }
    }

    /// Applies `uclamp_min` and/or `uclamp_max` (0..=1024) to thread `tid` (`0` = current thread)
    /// via `sched_setattr(2)`.
    #[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
    pub fn set_thread_uclamp(
        tid: i32,
        uclamp_min: Option<u32>,
        uclamp_max: Option<u32>,
    ) -> Result<(), i32> {
        if uclamp_min.is_none() && uclamp_max.is_none() {
            return Ok(());
        }
        let attr = build_uclamp_attr(uclamp_min, uclamp_max);
        // SAFETY: `attr` matches kernel `struct sched_attr` with `attr.size == 56`.
        let rc = unsafe {
            syscall(
                SYS_SCHED_SETATTR,
                tid as c_long,
                &attr as *const SchedAttr,
                0u32 as c_long,
            )
        };
        if rc < 0 {
            Err(last_errno())
        } else {
            Ok(())
        }
    }
}

#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    any(target_arch = "aarch64", target_arch = "x86_64")
))]
pub use linux_sched::{set_thread_affinity, set_thread_uclamp};

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn parse_cpu_list_handles_ranges_and_singles() {
        assert_eq!(parse_cpu_list("0-3\n"), vec![0, 1, 2, 3]);
        assert_eq!(parse_cpu_list("0, 2, 4-6, 2"), vec![0, 2, 4, 5, 6]);
        assert_eq!(parse_cpu_list("7"), vec![7]);
        assert!(parse_cpu_list("   \n").is_empty());
    }

    #[test]
    fn classify_four_tier_heterogeneous_soc() {
        // Example 1+3+2+2 topology with arbitrary policy IDs (0, 2, 4, 7)
        let topo = classify_clusters(vec![
            (7, vec![7], 3_210_000),
            (0, vec![0, 1], 2_016_000),
            (4, vec![4, 5, 6], 3_014_400),
            (2, vec![2, 3], 2_803_200),
        ]);
        assert_eq!(topo.total_cpus(), 8);
        assert_eq!(topo.little_cpus(), vec![0, 1]);
        assert_eq!(topo.cpus_for_tier(CoreTier::Mid), vec![2, 3]);
        assert_eq!(topo.cpus_for_tier(CoreTier::Big), vec![4, 5, 6]);
        assert_eq!(topo.prime_cpus(), vec![7]);
        assert_eq!(topo.big_and_prime_cpus(), vec![4, 5, 6, 7]);
    }

    #[test]
    fn classify_three_tier_and_homogeneous_socs() {
        let tri = classify_clusters(vec![
            (0, vec![0, 1, 2, 3], 1_800_000),
            (4, vec![4, 5, 6], 2_600_000),
            (7, vec![7], 3_100_000),
        ]);
        assert_eq!(tri.little_cpus(), vec![0, 1, 2, 3]);
        assert_eq!(tri.cpus_for_tier(CoreTier::Big), vec![4, 5, 6]);
        assert_eq!(tri.prime_cpus(), vec![7]);

        let smp = classify_clusters(vec![(0, vec![0, 1, 2, 3], 2_400_000)]);
        assert_eq!(smp.cpus_for_tier(CoreTier::Big), vec![0, 1, 2, 3]);
        assert_eq!(smp.prime_cpus(), vec![0, 1, 2, 3]);
    }

    #[test]
    fn sched_attr_layout_and_uclamp_clamping() {
        assert_eq!(core::mem::size_of::<SchedAttr>(), 56);
        let attr = build_uclamp_attr(Some(512), Some(2048));
        assert_eq!(attr.size, 56);
        assert_eq!(attr.sched_util_min, 512);
        assert_eq!(attr.sched_util_max, 1024);
        assert_eq!(
            attr.sched_flags,
            SCHED_FLAG_KEEP_POLICY
                | SCHED_FLAG_KEEP_PARAMS
                | SCHED_FLAG_UTIL_CLAMP_MIN
                | SCHED_FLAG_UTIL_CLAMP_MAX
        );
    }
}
