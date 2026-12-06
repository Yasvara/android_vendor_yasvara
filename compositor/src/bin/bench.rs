use std::time::Instant;
use yasvara_compositor::backdrop_cache::{
    self, YasBackdropCacheState, YasBackdropLayerDigest, YasBackdropQuery,
};
use yasvara_compositor::fastflip::{self, YasFastFlipState, YasTopologyLayerPod};
use yasvara_compositor::layer_dirty::{self, YasLayerDirtyGate};

fn main() {
    let iters: u64 = 1_000_000;

    // 1. Backdrop cache plan (6 layers below shade)
    let mut b_state = YasBackdropCacheState::default();
    backdrop_cache::init(&mut b_state);
    let q = YasBackdropQuery {
        blur_radius: 107,
        kaca_cfg_hash: 0xdeadbeef,
        blur_rect_l: 0,
        blur_rect_t: 0,
        blur_rect_r: 1280,
        blur_rect_b: 2772,
        output_dataspace: 142671872,
        enabled: 1,
    };
    let layers = [YasBackdropLayerDigest {
        buffer_id: 42,
        content_tag: 100,
        bounds_l: 0.0,
        bounds_t: 0.0,
        bounds_r: 1280.0,
        bounds_b: 2772.0,
        alpha: 1.0,
        dataspace: 142671872,
        flags: 0,
        transform_hash: 0x55,
    }; 6];
    let t0 = Instant::now();
    let mut sink = 0u64;
    for _ in 0..iters {
        let d = backdrop_cache::plan(&mut b_state, &q, &layers);
        sink = sink.wrapping_add(d.fingerprint);
    }
    let dt_blur_ns = t0.elapsed().as_nanos() as f64 / iters as f64;

    // 2. FastFlip topology hash (8 visible layers)
    let mut f_state = YasFastFlipState::default();
    fastflip::init(&mut f_state);
    let topo = [YasTopologyLayerPod {
        layer_id: 14,
        parent_id: 9,
        z_order: 1,
        flags: 1,
        bounds_l: 0,
        bounds_t: 0,
        bounds_r: 1280,
        bounds_b: 2772,
        alpha: 1.0,
        blur_radius: 0,
    }; 8];
    let t1 = Instant::now();
    for _ in 0..iters {
        let d = fastflip::eval(&mut f_state, &topo, 0);
        sink = sink.wrapping_add(d.topology_hash);
    }
    let dt_flip_ns = t1.elapsed().as_nanos() as f64 / iters as f64;

    // 3. LayerHistory dirty gate
    let mut g_state = YasLayerDirtyGate::default();
    layer_dirty::init(&mut g_state);
    let _ = layer_dirty::should_scan_inactive(&mut g_state, 124, 0);
    let t2 = Instant::now();
    for _ in 0..iters {
        sink = sink.wrapping_add(layer_dirty::should_scan_inactive(&mut g_state, 124, 0) as u64);
    }
    let dt_gate_ns = t2.elapsed().as_nanos() as f64 / iters as f64;

    println!(
        "yasvara_compositor_bench (sink={sink}): backdrop_plan={dt_blur_ns:.1}ns fastflip_8layers={dt_flip_ns:.1}ns layer_gate={dt_gate_ns:.1}ns"
    );
    // SPEC-0000 §6.1 speed gate: each planner call must stay strictly under 500 ns.
    assert!(dt_blur_ns < 500.0, "backdrop_plan exceeded 500 ns budget: {dt_blur_ns}");
    assert!(dt_flip_ns < 500.0, "fastflip exceeded 500 ns budget: {dt_flip_ns}");
    assert!(dt_gate_ns < 50.0, "layer_gate exceeded 50 ns budget: {dt_gate_ns}");
}
