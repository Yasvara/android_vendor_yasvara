//! `O(active)` dirty-inactive gate for `LayerHistory::partitionLayers`.
//!
//! `LayerHistory::partitionLayers(now)` walks every entry in `mInactiveLayerInfos` (~120 layers)
//! on every 120 Hz frame even when no inactive layer was touched since the last commit.
//! Tracking an inactive-mutation generation counter skips the inactive map walk in O(1) while
//! still scanning the tiny active map (~1-3 layers) for expiration.

#[repr(C)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct YasLayerDirtyGate {
    pub inactive_generation: u64,
    pub last_partition_generation: u64,
    pub skips: u64,
    pub scans: u64,
}

pub fn init(gate: &mut YasLayerDirtyGate) {
    *gate = YasLayerDirtyGate {
        inactive_generation: 1,
        last_partition_generation: 0,
        skips: 0,
        scans: 0,
    };
}

#[inline(always)]
pub fn mark_inactive_dirty(gate: &mut YasLayerDirtyGate) {
    gate.inactive_generation = gate.inactive_generation.wrapping_add(1);
}

#[inline(always)]
pub fn should_scan_inactive(
    gate: &mut YasLayerDirtyGate,
    inactive_count: u32,
    force_scan: u32,
) -> u32 {
    if inactive_count == 0 {
        gate.last_partition_generation = gate.inactive_generation;
        gate.skips = gate.skips.wrapping_add(1);
        return 0;
    }
    if force_scan == 0 && gate.inactive_generation == gate.last_partition_generation {
        gate.skips = gate.skips.wrapping_add(1);
        return 0;
    }
    gate.last_partition_generation = gate.inactive_generation;
    gate.scans = gate.scans.wrapping_add(1);
    1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn skips_inactive_scan_when_clean() {
        let mut g = YasLayerDirtyGate::default();
        init(&mut g);
        // Initial frame must scan once.
        assert_eq!(should_scan_inactive(&mut g, 120, 0), 1);
        // Next steady scroll frames skip O(120) walk.
        assert_eq!(should_scan_inactive(&mut g, 120, 0), 0);
        assert_eq!(should_scan_inactive(&mut g, 120, 0), 0);
        assert_eq!(g.skips, 2);
        assert_eq!(g.scans, 1);

        // Recording on an inactive layer flips generation -> next frame scans once.
        mark_inactive_dirty(&mut g);
        assert_eq!(should_scan_inactive(&mut g, 120, 0), 1);
        assert_eq!(should_scan_inactive(&mut g, 120, 0), 0);
    }
}
