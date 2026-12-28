//! Pure-Rust Real-Time Scheduler, Big/Mid-Core Affinity Pinning, Monotonic Clock,
//! and CPU DMA Latency PM QoS Guard for 120Hz rendering threads.
//!
//! Zero external crates: all Linux UAPI structs and libc symbols are declared directly.

use std::ffi::{c_int, c_long, c_uint};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::mem::size_of;
use std::path::Path;

// ---------------------------------------------------------------------------
// Linux UAPI constants & structs
// ---------------------------------------------------------------------------

const CLOCK_MONOTONIC: c_int = 1;
const SCHED_RR: c_int = 2;
const SCHED_RESET_ON_FORK: c_int = 0x4000_0000;
const PRIO_PROCESS: c_int = 0;

const FIFO_PRIO_MIN: i32 = 1;
const FIFO_PRIO_MAX: i32 = 10;
const FALLBACK_NICE: c_int = -15;

const SYSFS_CPU_DIR: &str = "/sys/devices/system/cpu";
const CPU_DMA_LATENCY_PATH: &str = "/dev/cpu_dma_latency";

#[repr(C)]
struct Timespec {
    tv_sec: c_long,
    tv_nsec: c_long,
}

#[repr(C)]
struct SchedParam {
    sched_priority: c_int,
}

/// Safe wrapper around Linux `cpu_set_t` (1024-bit affinity mask on 64-bit Linux).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CpuSet {
    bits: [usize; 16],
}

impl CpuSet {
    const BITS_PER_WORD: usize = usize::BITS as usize;

    /// Creates an empty CPU affinity mask.
    pub const fn new() -> Self {
        Self { bits: [0; 16] }
    }

    /// Maximum number of CPUs representable by this mask.
    pub const fn capacity() -> usize {
        16 * Self::BITS_PER_WORD
    }

    /// Marks `cpu` as allowed in the mask. Returns `false` if out of range.
    pub fn set(&mut self, cpu: usize) -> bool {
        let word = cpu / Self::BITS_PER_WORD;
        let bit = cpu % Self::BITS_PER_WORD;
        if word >= self.bits.len() {
            return false;
        }
        self.bits[word] |= 1usize << bit;
        true
    }

    /// Removes `cpu` from the mask. Returns `false` if out of range.
    pub fn clear(&mut self, cpu: usize) -> bool {
        let word = cpu / Self::BITS_PER_WORD;
        let bit = cpu % Self::BITS_PER_WORD;
        if word >= self.bits.len() {
            return false;
        }
        self.bits[word] &= !(1usize << bit);
        true
    }

    /// Returns `true` if `cpu` is set in the mask.
    pub fn is_set(&self, cpu: usize) -> bool {
        let word = cpu / Self::BITS_PER_WORD;
        let bit = cpu % Self::BITS_PER_WORD;
        if word >= self.bits.len() {
            return false;
        }
        (self.bits[word] & (1usize << bit)) != 0
    }

    /// Returns the number of CPUs enabled in the mask.
    pub fn count(&self) -> usize {
        self.bits.iter().map(|w| w.count_ones() as usize).sum()
    }

    /// Builds a `CpuSet` from a slice of CPU indices.
    pub fn from_cpus(cpus: &[usize]) -> Self {
        let mut set = Self::new();
        for &cpu in cpus {
            set.set(cpu);
        }
        set
    }

    /// Returns the underlying bitmask words.
    pub fn as_bits(&self) -> &[usize; 16] {
        &self.bits
    }
}

impl Default for CpuSet {
    fn default() -> Self {
        Self::new()
    }
}

extern "C" {
    fn clock_gettime(clk_id: c_int, tp: *mut Timespec) -> c_int;
    fn sched_setscheduler(pid: c_int, policy: c_int, param: *const SchedParam) -> c_int;
    fn setpriority(which: c_int, who: c_uint, prio: c_int) -> c_int;
    fn sched_setaffinity(pid: c_int, cpusetsize: usize, mask: *const CpuSet) -> c_int;
}

// ---------------------------------------------------------------------------
// 1. Monotonic Nanosecond Clock
// ---------------------------------------------------------------------------

/// Returns the current `CLOCK_MONOTONIC` timestamp in nanoseconds with zero allocations.
#[inline]
pub fn monotonic_ns() -> u64 {
    let mut ts = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `ts` is a valid, properly aligned `Timespec` pointer for `clock_gettime`.
    let rc = unsafe { clock_gettime(CLOCK_MONOTONIC, &mut ts) };
    if rc != 0 || ts.tv_sec < 0 || ts.tv_nsec < 0 {
        return 0;
    }
    (ts.tv_sec as u64)
        .saturating_mul(1_000_000_000)
        .saturating_add(ts.tv_nsec as u64)
}

// ---------------------------------------------------------------------------
// 2. Real-Time Priority Scheduling
// ---------------------------------------------------------------------------

/// Elevates the current thread to real-time `SCHED_RR | SCHED_RESET_ON_FORK` scheduling
/// priority (clamped safely to `1..=10`) so recovery UI stays smooth without starving
/// `fastbootd`, `minadbd`, or kernel worker threads, and without leaking RT priority to
/// forked child processes.
///
/// If `SCHED_RR` fails (e.g. non-root host), gracefully falls back to
/// `setpriority(PRIO_PROCESS, 0, -15)` and reports which mode succeeded
/// (`"SCHED_RR"` vs `"nice(-15)"`).
pub fn enable_rt_priority(fifo_prio: i32) -> Result<&'static str, String> {
    let clamped = fifo_prio.clamp(FIFO_PRIO_MIN, FIFO_PRIO_MAX);
    let param = SchedParam {
        sched_priority: clamped as c_int,
    };

    // SAFETY: `pid = 0` targets the calling thread; `param` points to a valid `SchedParam`.
    let rc = unsafe { sched_setscheduler(0, SCHED_RR | SCHED_RESET_ON_FORK, &param) };
    if rc == 0 {
        return Ok("SCHED_RR");
    }
    let rr_err = io::Error::last_os_error();

    // SAFETY: `PRIO_PROCESS` with `who = 0` targets the calling thread/process.
    let nice_rc = unsafe { setpriority(PRIO_PROCESS, 0, FALLBACK_NICE) };
    if nice_rc == 0 {
        return Ok("nice(-15)");
    }
    let nice_err = io::Error::last_os_error();

    Err(format!(
        "sched_setscheduler(SCHED_RR|RESET_ON_FORK, {}) failed ({}); fallback setpriority({}) failed ({})",
        clamped, rr_err, FALLBACK_NICE, nice_err
    ))
}

// ---------------------------------------------------------------------------
// 3. Big/Mid Performance Core Pinning
// ---------------------------------------------------------------------------

/// Parses a sysfs CPU directory name (e.g. `"cpu0"`, `"cpu7"`) into its numeric CPU index.
pub fn parse_cpu_index(dir_name: &str) -> Option<usize> {
    let rest = dir_name.strip_prefix("cpu")?;
    if rest.is_empty() || !rest.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    rest.parse::<usize>().ok()
}

/// Identifies mid + big performance cores from `(cpu_id, cpuinfo_max_freq_khz)` pairs:
/// returns sorted CPU indices whose `max_freq` is strictly above the minimum cluster's
/// `max_freq` (e.g. `cpu2..=7` on Snapdragon 8s Gen 4 / `onyx`).
pub fn select_perf_cores(core_freqs: &[(usize, u64)]) -> Vec<usize> {
    let min_freq = match core_freqs.iter().map(|&(_, freq)| freq).min() {
        Some(f) => f,
        None => return Vec::new(),
    };

    let mut perf: Vec<usize> = core_freqs
        .iter()
        .filter_map(|&(cpu, freq)| if freq > min_freq { Some(cpu) } else { None })
        .collect();
    perf.sort_unstable();
    perf.dedup();
    perf
}

/// Reads `(cpu_id, cpuinfo_max_freq)` pairs from a sysfs CPU root directory.
pub fn read_cpu_max_freqs_from(sysfs_cpu_dir: &Path) -> Result<Vec<(usize, u64)>, String> {
    let entries = fs::read_dir(sysfs_cpu_dir)
        .map_err(|e| format!("failed to read {}: {}", sysfs_cpu_dir.display(), e))?;

    let mut freqs = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name_str = match name.to_str() {
            Some(s) => s,
            None => continue,
        };
        let cpu_id = match parse_cpu_index(name_str) {
            Some(id) => id,
            None => continue,
        };

        let freq_path = entry.path().join("cpufreq/cpuinfo_max_freq");
        if let Ok(raw) = fs::read_to_string(&freq_path) {
            if let Ok(freq_khz) = raw.trim().parse::<u64>() {
                freqs.push((cpu_id, freq_khz));
            }
        }
    }

    if freqs.is_empty() {
        return Err(format!(
            "no readable cpufreq/cpuinfo_max_freq entries found under {}",
            sysfs_cpu_dir.display()
        ));
    }

    freqs.sort_unstable_by_key(|&(cpu, _)| cpu);
    Ok(freqs)
}

/// Pins the calling thread to mid + big performance cores detected via
/// `/sys/devices/system/cpu/cpu*/cpufreq/cpuinfo_max_freq`.
///
/// Returns the sorted list of pinned CPU indices on success.
pub fn pin_to_perf_cores() -> Result<Vec<usize>, String> {
    let core_freqs = read_cpu_max_freqs_from(Path::new(SYSFS_CPU_DIR))?;
    let perf_cores = select_perf_cores(&core_freqs);
    if perf_cores.is_empty() {
        return Err(
            "no performance cores above minimum cluster frequency (homogeneous CPU topology)"
                .to_string(),
        );
    }

    let mask = CpuSet::from_cpus(&perf_cores);
    if mask.count() == 0 {
        return Err(format!(
            "selected performance cores {:?} exceed CpuSet capacity ({})",
            perf_cores,
            CpuSet::capacity()
        ));
    }

    // SAFETY: `pid = 0` targets the calling thread; `mask` is a valid `#[repr(C)] CpuSet`.
    let rc = unsafe { sched_setaffinity(0, size_of::<CpuSet>(), &mask) };
    if rc != 0 {
        return Err(format!(
            "sched_setaffinity({:?}) failed: {}",
            perf_cores,
            io::Error::last_os_error()
        ));
    }

    Ok(perf_cores)
}

// ---------------------------------------------------------------------------
// 4. CPU DMA Latency PM QoS Guard
// ---------------------------------------------------------------------------

/// RAII guard for `/dev/cpu_dma_latency` PM QoS.
///
/// While acquired, holds an open file descriptor to `/dev/cpu_dma_latency` with
/// `0i32.to_ne_bytes()` written so the kernel prevents deep C-state entry and
/// wakeup jitter during 120Hz scrolling/animations. Calling [`release`](Self::release)
/// or dropping the guard closes the descriptor and restores full idle power savings.
#[derive(Debug)]
pub struct CpuDmaLatencyGuard {
    file: Option<File>,
    target_latency_us: i32,
}

impl CpuDmaLatencyGuard {
    /// Creates an idle guard targeting `0` µs DMA latency (not yet acquired).
    pub const fn new() -> Self {
        Self {
            file: None,
            target_latency_us: 0,
        }
    }

    /// Creates an idle guard with a custom latency budget in microseconds (clamped to `>= 0`).
    pub const fn with_latency_us(target_latency_us: i32) -> Self {
        let clamped = if target_latency_us < 0 {
            0
        } else {
            target_latency_us
        };
        Self {
            file: None,
            target_latency_us: clamped,
        }
    }

    /// Acquires the PM QoS latency lock on `/dev/cpu_dma_latency`.
    /// Calling `acquire()` when already active is a no-op returning `Ok(())`.
    pub fn acquire(&mut self) -> Result<(), String> {
        self.acquire_path(Path::new(CPU_DMA_LATENCY_PATH))
    }

    /// Acquires the PM QoS latency lock on a specific device/file path.
    pub fn acquire_path(&mut self, path: &Path) -> Result<(), String> {
        if self.file.is_some() {
            return Ok(());
        }

        let mut file = OpenOptions::new()
            .write(true)
            .open(path)
            .map_err(|e| format!("failed to open {}: {}", path.display(), e))?;

        let bytes = self.target_latency_us.to_ne_bytes();
        file.write_all(&bytes)
            .map_err(|e| format!("failed to write latency {}us to {}: {}", self.target_latency_us, path.display(), e))?;

        self.file = Some(file);
        Ok(())
    }

    /// Releases the PM QoS latency lock by closing the file descriptor,
    /// immediately restoring deep C-state power savings.
    pub fn release(&mut self) {
        let _ = self.file.take();
    }

    /// Returns `true` if the PM QoS latency constraint is currently held.
    pub fn is_active(&self) -> bool {
        self.file.is_some()
    }
}

impl Default for CpuDmaLatencyGuard {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for CpuDmaLatencyGuard {
    fn drop(&mut self) {
        self.release();
    }
}

// ---------------------------------------------------------------------------
// Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn test_monotonic_ns_is_nonzero_and_monotonic() {
        let t0 = monotonic_ns();
        assert!(t0 > 0, "CLOCK_MONOTONIC should return non-zero nanoseconds");

        let mut prev = t0;
        for _ in 0..64 {
            let now = monotonic_ns();
            assert!(
                now >= prev,
                "monotonic_ns regressed: prev={} now={}",
                prev,
                now
            );
            prev = now;
        }

        std::thread::sleep(Duration::from_millis(2));
        let t1 = monotonic_ns();
        assert!(
            t1 > t0,
            "monotonic_ns did not advance after sleep: t0={} t1={}",
            t0,
            t1
        );
        assert!(
            t1 - t0 >= 1_000_000,
            "expected at least 1ms elapsed, got {}ns",
            t1 - t0
        );
    }

    #[test]
    fn test_select_perf_cores_snapdragon_8s_gen4_onyx() {
        // Snapdragon 8s Gen 4 (onyx) 4-cluster topology:
        // cpu0..1 = 2016000 kHz, cpu2..4 = 2803200 kHz,
        // cpu5..6 = 2956800 kHz, cpu7 = 3014400 kHz
        let onyx_cores = vec![
            (0, 2_016_000),
            (1, 2_016_000),
            (2, 2_803_200),
            (3, 2_803_200),
            (4, 2_803_200),
            (5, 2_956_800),
            (6, 2_956_800),
            (7, 3_014_400),
        ];
        assert_eq!(select_perf_cores(&onyx_cores), vec![2, 3, 4, 5, 6, 7]);
    }

    #[test]
    fn test_select_perf_cores_unsorted_and_edge_cases() {
        // Unsorted input with duplicates
        let unsorted = vec![
            (7, 3_014_400),
            (1, 2_016_000),
            (5, 2_956_800),
            (2, 2_803_200),
            (5, 2_956_800),
            (0, 2_016_000),
        ];
        assert_eq!(select_perf_cores(&unsorted), vec![2, 5, 7]);

        // Homogeneous topology: all cores at same frequency -> no distinct perf cluster
        let homogeneous = vec![(0, 3_600_000), (1, 3_600_000), (2, 3_600_000)];
        assert!(select_perf_cores(&homogeneous).is_empty());

        // Empty input
        assert!(select_perf_cores(&[]).is_empty());
    }

    #[test]
    fn test_parse_cpu_index() {
        assert_eq!(parse_cpu_index("cpu0"), Some(0));
        assert_eq!(parse_cpu_index("cpu7"), Some(7));
        assert_eq!(parse_cpu_index("cpu128"), Some(128));
        assert_eq!(parse_cpu_index("cpu"), None);
        assert_eq!(parse_cpu_index("cpufreq"), None);
        assert_eq!(parse_cpu_index("cpuidle"), None);
        assert_eq!(parse_cpu_index("cpu0a"), None);
        assert_eq!(parse_cpu_index("node0"), None);
    }

    #[test]
    fn test_read_cpu_max_freqs_from_mock_sysfs() {
        let base = std::env::temp_dir().join(format!(
            "pulih_rt_sched_sysfs_{}_{}",
            std::process::id(),
            monotonic_ns()
        ));
        let mock_clusters = [
            ("cpu0", "2016000\n"),
            ("cpu1", "2016000\n"),
            ("cpu2", "2803200\n"),
            ("cpu3", "2803200\n"),
            ("cpu4", "2803200\n"),
            ("cpu5", "2956800\n"),
            ("cpu6", "2956800\n"),
            ("cpu7", "3014400\n"),
        ];
        for (cpu, freq) in &mock_clusters {
            let dir = base.join(cpu).join("cpufreq");
            fs::create_dir_all(&dir).expect("create mock sysfs dir");
            fs::write(dir.join("cpuinfo_max_freq"), freq).expect("write mock freq");
        }
        // Non-CPU directory should be ignored
        fs::create_dir_all(base.join("cpufreq")).expect("create non-cpu dir");

        let parsed = read_cpu_max_freqs_from(&base).expect("parse mock sysfs");
        let _ = fs::remove_dir_all(&base);

        assert_eq!(parsed.len(), 8);
        assert_eq!(select_perf_cores(&parsed), vec![2, 3, 4, 5, 6, 7]);
    }

    #[test]
    fn test_cpuset_bitmask_encoding() {
        let mut set = CpuSet::new();
        assert_eq!(set.count(), 0);
        assert!(!set.is_set(0));

        // Onyx perf cores cpu2..=7 -> bits 2..=7 = 0b1111_1100 = 0xFC
        let onyx_mask = CpuSet::from_cpus(&[2, 3, 4, 5, 6, 7]);
        assert_eq!(onyx_mask.count(), 6);
        assert_eq!(onyx_mask.as_bits()[0], 0b1111_1100usize);
        assert!(!onyx_mask.is_set(0));
        assert!(!onyx_mask.is_set(1));
        for cpu in 2..=7 {
            assert!(onyx_mask.is_set(cpu));
        }

        // Cross-word boundary bit encoding (word 0, word 1, word 15)
        let bpw = usize::BITS as usize;
        assert!(set.set(0));
        assert!(set.set(bpw - 1));
        assert!(set.set(bpw));
        assert!(set.set(bpw + 5));
        assert!(set.set(CpuSet::capacity() - 1));
        assert!(!set.set(CpuSet::capacity())); // out-of-range rejected

        assert_eq!(set.as_bits()[0], 1usize | (1usize << (bpw - 1)));
        assert_eq!(set.as_bits()[1], 1usize | (1usize << 5));
        assert_eq!(set.as_bits()[15], 1usize << (bpw - 1));
        assert_eq!(set.count(), 5);

        assert!(set.clear(bpw));
        assert!(!set.is_set(bpw));
        assert_eq!(set.as_bits()[1], 1usize << 5);
        assert_eq!(set.count(), 4);
    }

    #[test]
    fn test_cpu_dma_latency_guard_acquire_release_and_drop() {
        let mock_dev = std::env::temp_dir().join(format!(
            "pulih_cpu_dma_latency_{}_{}",
            std::process::id(),
            monotonic_ns()
        ));
        // Create backing file so OpenOptions::write(true) can open it
        fs::write(&mock_dev, b"").expect("create mock latency file");

        {
            let mut guard = CpuDmaLatencyGuard::new();
            assert!(!guard.is_active());

            guard
                .acquire_path(&mock_dev)
                .expect("acquire on mock device should succeed");
            assert!(guard.is_active());

            // Idempotent second acquire
            guard
                .acquire_path(&mock_dev)
                .expect("second acquire should be a no-op");
            assert!(guard.is_active());

            // Verify 0i32 in native-endian bytes was written
            let written = fs::read(&mock_dev).expect("read mock latency file");
            assert_eq!(written, 0i32.to_ne_bytes());

            // Explicit release restores idle state
            guard.release();
            assert!(!guard.is_active());

            // Re-acquire and verify Drop safely closes without panic
            guard
                .acquire_path(&mock_dev)
                .expect("re-acquire should succeed");
            assert!(guard.is_active());
        } // Drop runs here

        // Dropping an idle guard is also safe
        let idle = CpuDmaLatencyGuard::default();
        assert!(!idle.is_active());
        drop(idle);

        let _ = fs::remove_file(&mock_dev);
    }
}
