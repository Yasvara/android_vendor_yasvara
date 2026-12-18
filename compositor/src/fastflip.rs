//! `Yasvara-FastFlip`: Topology-invariant buffer-only commit detector.
//!
//! Single linear pass over visible layer PODs computes a 64-bit topology digest. When the
//! digest matches the previous frame and no structural transaction occurred, the frame is
//! strictly a buffer-only update (steady scrolling / video / game), enabling fast-path commit.

use crate::FastHasher64;

#[repr(C)]
#[derive(Copy, Clone, Debug, Default, PartialEq)]
pub struct YasTopologyLayerPod {
    pub layer_id: i32,
    pub parent_id: i32,
    pub z_order: i32,
    pub flags: u32,
    pub bounds_l: i32,
    pub bounds_t: i32,
    pub bounds_r: i32,
    pub bounds_b: i32,
    pub alpha: f32,
    pub blur_radius: u32,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct YasFastFlipState {
    pub last_topology_hash: u64,
    pub last_layer_count: u32,
    pub steady_streak: u32,
    pub fast_frames: u64,
    pub full_frames: u64,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct YasFastFlipDecision {
    pub is_topology_invariant: u32,
    pub steady_streak: u32,
    pub topology_hash: u64,
}

pub fn init(state: &mut YasFastFlipState) {
    *state = YasFastFlipState::default();
}

pub fn eval(
    state: &mut YasFastFlipState,
    layers: &[YasTopologyLayerPod],
    has_structural_change: u32,
) -> YasFastFlipDecision {
    let mut hasher = FastHasher64::new(0x5941_5356_464c_4950u64); // "YASVFLIP"
    hasher.fold(layers.len() as u64);

    for l in layers {
        let w0 = ((l.layer_id as u32 as u64) << 32) | (l.parent_id as u32 as u64);
        let w1 = ((l.z_order as u32 as u64) << 32) | (l.flags as u64);
        let w2 = ((l.bounds_l as u32 as u64) << 32) | (l.bounds_t as u32 as u64);
        let w3 = ((l.bounds_r as u32 as u64) << 32) | (l.bounds_b as u32 as u64);
        let a_bits = if l.alpha == 0.0 { 0 } else { l.alpha.to_bits() };
        let w4 = ((a_bits as u64) << 32) | (l.blur_radius as u64);
        hasher.fold(w0);
        hasher.fold(w1);
        hasher.fold(w2);
        hasher.fold(w3);
        hasher.fold(w4);
    }
    let mut h = hasher.finish();
    if h == 0 {
        h = 1;
    }

    let invariant = has_structural_change == 0
        && state.last_topology_hash != 0
        && state.last_topology_hash == h
        && state.last_layer_count == layers.len() as u32;

    if invariant {
        state.steady_streak = state.steady_streak.saturating_add(1);
        state.fast_frames = state.fast_frames.wrapping_add(1);
    } else {
        state.last_topology_hash = h;
        state.last_layer_count = layers.len() as u32;
        state.steady_streak = 0;
        state.full_frames = state.full_frames.wrapping_add(1);
    }

    YasFastFlipDecision {
        is_topology_invariant: if invariant { 1 } else { 0 },
        steady_streak: state.steady_streak,
        topology_hash: h,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_steady_scroll_topology() {
        let mut st = YasFastFlipState::default();
        init(&mut st);
        let layers = [
            YasTopologyLayerPod {
                layer_id: 14,
                parent_id: 9,
                z_order: 0,
                flags: 1,
                bounds_l: 0,
                bounds_t: 0,
                bounds_r: 1280,
                bounds_b: 2772,
                alpha: 1.0,
                blur_radius: 0,
            },
            YasTopologyLayerPod {
                layer_id: 81,
                parent_id: 75,
                z_order: 15,
                flags: 1,
                bounds_l: 0,
                bounds_t: 0,
                bounds_r: 1280,
                bounds_b: 170,
                alpha: 1.0,
                blur_radius: 0,
            },
        ];

        assert_eq!(eval(&mut st, &layers, 0).is_topology_invariant, 0);
        let d1 = eval(&mut st, &layers, 0);
        assert_eq!(d1.is_topology_invariant, 1);
        assert_eq!(d1.steady_streak, 1);

        // Structural flag breaks fast-path immediately.
        assert_eq!(eval(&mut st, &layers, 1).is_topology_invariant, 0);
    }
}
