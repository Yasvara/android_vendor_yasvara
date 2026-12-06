//! Kaca-RT static-backdrop zero-pass blur planner.
//!
//! Computes a single-pass 64-bit fingerprint over all layers strictly below a blurred layer.
//! When the backdrop, blur radius, blur rect, dataspace, and Kaca config match a cached slot,
//! `SkiaRenderEngine` reuses the cached blurred texture with **0 Dual-Kawase GPU passes**.

use crate::fold64;

pub const BACKDROP_CACHE_SLOTS: usize = 1;

pub const BLUR_ACTION_REGENERATE: u32 = 0;
pub const BLUR_ACTION_REUSE: u32 = 1;

#[repr(C)]
#[derive(Copy, Clone, Debug, Default, PartialEq)]
pub struct YasBackdropLayerDigest {
    pub buffer_id: u64,
    pub content_tag: u64,
    pub bounds_l: f32,
    pub bounds_t: f32,
    pub bounds_r: f32,
    pub bounds_b: f32,
    pub alpha: f32,
    pub dataspace: u32,
    pub flags: u32,
    pub transform_hash: u32,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct YasBackdropQuery {
    pub blur_radius: u32,
    pub kaca_cfg_hash: u32,
    pub blur_rect_l: i32,
    pub blur_rect_t: i32,
    pub blur_rect_r: i32,
    pub blur_rect_b: i32,
    pub output_dataspace: u32,
    pub enabled: u32,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct YasBackdropCacheSlot {
    pub fingerprint: u64,
    pub blur_radius: u32,
    pub valid: u32,
    pub blur_rect_l: i32,
    pub blur_rect_t: i32,
    pub blur_rect_r: i32,
    pub blur_rect_b: i32,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct YasBackdropCacheState {
    pub slots: [YasBackdropCacheSlot; BACKDROP_CACHE_SLOTS],
    pub next_victim: u32,
    pub _pad: u32,
    pub hits: u64,
    pub misses: u64,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct YasBlurCacheDecision {
    pub action: u32,
    pub slot_index: u32,
    pub fingerprint: u64,
}

#[inline(always)]
fn f32_canonical_bits(v: f32) -> u32 {
    // Normalize -0.0 to +0.0 so identical geometry always hashes identically.
    if v == 0.0 {
        0
    } else {
        v.to_bits()
    }
}

pub fn init(state: &mut YasBackdropCacheState) {
    *state = YasBackdropCacheState::default();
}

pub fn invalidate(state: &mut YasBackdropCacheState) {
    for slot in &mut state.slots {
        slot.valid = 0;
        slot.fingerprint = 0;
    }
}

pub fn fingerprint(query: &YasBackdropQuery, layers: &[YasBackdropLayerDigest]) -> u64 {
    let mut h = 0x5941_5356_4b41_4341u64; // "YASVKACA"
    let q0 = ((query.blur_radius as u64) << 32) | (query.kaca_cfg_hash as u64);
    let q1 = ((query.blur_rect_l as u32 as u64) << 32) | (query.blur_rect_t as u32 as u64);
    let q2 = ((query.blur_rect_r as u32 as u64) << 32) | (query.blur_rect_b as u32 as u64);
    let q3 = ((query.output_dataspace as u64) << 32) | (layers.len() as u32 as u64);
    h = fold64(h, q0);
    h = fold64(h, q1);
    h = fold64(h, q2);
    h = fold64(h, q3);

    for l in layers {
        h = fold64(h, l.buffer_id);
        h = fold64(h, l.content_tag);
        let b0 = ((f32_canonical_bits(l.bounds_l) as u64) << 32)
            | (f32_canonical_bits(l.bounds_t) as u64);
        let b1 = ((f32_canonical_bits(l.bounds_r) as u64) << 32)
            | (f32_canonical_bits(l.bounds_b) as u64);
        let m0 = ((f32_canonical_bits(l.alpha) as u64) << 32) | (l.dataspace as u64);
        let m1 = ((l.flags as u64) << 32) | (l.transform_hash as u64);
        h = fold64(h, b0);
        h = fold64(h, b1);
        h = fold64(h, m0);
        h = fold64(h, m1);
    }
    if h == 0 {
        1
    } else {
        h
    }
}

pub fn plan(
    state: &mut YasBackdropCacheState,
    query: &YasBackdropQuery,
    layers: &[YasBackdropLayerDigest],
) -> YasBlurCacheDecision {
    if query.enabled == 0 || query.blur_radius == 0 {
        return YasBlurCacheDecision {
            action: BLUR_ACTION_REGENERATE,
            slot_index: 0,
            fingerprint: 0,
        };
    }

    // Never reuse across protected buffers (flag bit 1) to respect DRM isolation.
    for l in layers {
        if (l.flags & 2) != 0 {
            state.misses = state.misses.wrapping_add(1);
            return YasBlurCacheDecision {
                action: BLUR_ACTION_REGENERATE,
                slot_index: 0,
                fingerprint: 0,
            };
        }
    }

    let fp = fingerprint(query, layers);

    for (idx, slot) in state.slots.iter().enumerate() {
        if slot.valid != 0
            && slot.fingerprint == fp
            && slot.blur_radius == query.blur_radius
            && slot.blur_rect_l == query.blur_rect_l
            && slot.blur_rect_t == query.blur_rect_t
            && slot.blur_rect_r == query.blur_rect_r
            && slot.blur_rect_b == query.blur_rect_b
        {
            state.hits = state.hits.wrapping_add(1);
            return YasBlurCacheDecision {
                action: BLUR_ACTION_REUSE,
                slot_index: idx as u32,
                fingerprint: fp,
            };
        }
    }

    let victim = (state.next_victim as usize) % BACKDROP_CACHE_SLOTS;
    state.next_victim = ((victim + 1) % BACKDROP_CACHE_SLOTS) as u32;
    state.slots[victim] = YasBackdropCacheSlot {
        fingerprint: fp,
        blur_radius: query.blur_radius,
        valid: 1,
        blur_rect_l: query.blur_rect_l,
        blur_rect_t: query.blur_rect_t,
        blur_rect_r: query.blur_rect_r,
        blur_rect_b: query.blur_rect_b,
    };
    state.misses = state.misses.wrapping_add(1);
    YasBlurCacheDecision {
        action: BLUR_ACTION_REGENERATE,
        slot_index: victim as u32,
        fingerprint: fp,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_query(radius: u32) -> YasBackdropQuery {
        YasBackdropQuery {
            blur_radius: radius,
            kaca_cfg_hash: 0x1234,
            blur_rect_l: 0,
            blur_rect_t: 0,
            blur_rect_r: 1280,
            blur_rect_b: 2772,
            output_dataspace: 142671872,
            enabled: 1,
        }
    }

    fn sample_layers(frame: u64) -> [YasBackdropLayerDigest; 2] {
        [
            YasBackdropLayerDigest {
                buffer_id: 101,
                content_tag: 1,
                bounds_l: 0.0,
                bounds_t: 0.0,
                bounds_r: 1280.0,
                bounds_b: 2772.0,
                alpha: 1.0,
                dataspace: 142671872,
                flags: 0,
                transform_hash: 0xaa,
            },
            YasBackdropLayerDigest {
                buffer_id: 202,
                content_tag: frame,
                bounds_l: 0.0,
                bounds_t: 0.0,
                bounds_r: 1280.0,
                bounds_b: 2772.0,
                alpha: 1.0,
                dataspace: 142671872,
                flags: 0,
                transform_hash: 0xbb,
            },
        ]
    }

    #[test]
    fn static_backdrop_reuses_cached_blur() {
        let mut st = YasBackdropCacheState::default();
        init(&mut st);
        let q = sample_query(107);
        let layers = sample_layers(42);

        let d0 = plan(&mut st, &q, &layers);
        assert_eq!(d0.action, BLUR_ACTION_REGENERATE);
        assert_eq!(st.misses, 1);

        // Identical next frame: zero GPU Kawase passes!
        let d1 = plan(&mut st, &q, &layers);
        assert_eq!(d1.action, BLUR_ACTION_REUSE);
        assert_eq!(d1.slot_index, d0.slot_index);
        assert_eq!(st.hits, 1);

        // Changing content_tag (app behind shade scrolled) invalidates immediately.
        let layers2 = sample_layers(43);
        let d2 = plan(&mut st, &q, &layers2);
        assert_eq!(d2.action, BLUR_ACTION_REGENERATE);
        assert_eq!(st.misses, 2);
    }

    #[test]
    fn protected_layer_never_caches() {
        let mut st = YasBackdropCacheState::default();
        let q = sample_query(80);
        let mut layers = sample_layers(1);
        layers[0].flags = 2; // protected
        assert_eq!(plan(&mut st, &q, &layers).action, BLUR_ACTION_REGENERATE);
        assert_eq!(plan(&mut st, &q, &layers).action, BLUR_ACTION_REGENERATE);
        assert_eq!(st.hits, 0);
    }

    #[test]
    fn kill_switch_disables_caching() {
        let mut st = YasBackdropCacheState::default();
        let mut q = sample_query(107);
        q.enabled = 0;
        let layers = sample_layers(1);
        assert_eq!(plan(&mut st, &q, &layers).action, BLUR_ACTION_REGENERATE);
        assert_eq!(plan(&mut st, &q, &layers).action, BLUR_ACTION_REGENERATE);
        assert_eq!(st.hits, 0);
        assert_eq!(st.misses, 0);
    }
}
