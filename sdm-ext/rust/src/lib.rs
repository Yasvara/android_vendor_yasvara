//! Yasvara SDM Extension Rust Core (`#![no_std]`, zero external crates).
//!
//! Fixed-pool handle allocator (zero heap allocations even at creation time!):
//! up to 8 concurrent displays (`MAX_INSTANCES = 8`) backed by static slots.

#![cfg_attr(not(test), no_std)]

pub mod abi;
pub mod partial_update;
pub mod precheck;
pub mod rect;
pub mod resource;
pub mod strategy;

use core::sync::atomic::{AtomicBool, Ordering};
use partial_update::{YasPuConfig, YasPuEngine, YasPuFrameIn, YasPuOut};
use precheck::{YasDispCaps, YasHwCoreCaps, YasPrecheckIn, YasPrecheckOut};
use resource::{YasPipeTable, YasResPrepareIn, YasResPrepareOut};
use strategy::{YasStrategyConfig, YasStrategyEngine, YasStrategyFrameIn, YasStrategyPlanOut, YasStrategyStats};

#[cfg(all(not(test), feature = "standalone"))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

const MAX_INSTANCES: usize = 8;

struct PuSlot {
    in_use: AtomicBool,
    engine: core::cell::UnsafeCell<YasPuEngine>,
}
unsafe impl Sync for PuSlot {}

const fn empty_pu_slot() -> PuSlot {
    PuSlot {
        in_use: AtomicBool::new(false),
        engine: core::cell::UnsafeCell::new(YasPuEngine {
            cfg: YasPuConfig {
                mixer_w: 0, mixer_h: 0, panel_w: 0, panel_h: 0, fb_w: 0, fb_h: 0,
                split_left: 0, min_roi_w: 0, min_roi_h: 0,
                left_align: 1, width_align: 1, top_align: 1, height_align: 1,
                max_roi_count: 1, is_src_split: 0, is_device_split: 0,
                is_video_mode: 0, partial_update_supported: 0, needs_roi_merge: 0,
                flip_h: 0, flip_v: 0, _pad: 0,
            },
            enabled: true,
            frames_total: 0,
            frames_partial: 0,
        }),
    }
}

static PU_POOL: [PuSlot; MAX_INSTANCES] = [
    empty_pu_slot(), empty_pu_slot(), empty_pu_slot(), empty_pu_slot(),
    empty_pu_slot(), empty_pu_slot(), empty_pu_slot(), empty_pu_slot(),
];

static STRAT_IN_USE: [AtomicBool; MAX_INSTANCES] = [
    AtomicBool::new(false), AtomicBool::new(false), AtomicBool::new(false), AtomicBool::new(false),
    AtomicBool::new(false), AtomicBool::new(false), AtomicBool::new(false), AtomicBool::new(false),
];

struct StratPool(core::cell::UnsafeCell<[core::mem::MaybeUninit<YasStrategyEngine>; MAX_INSTANCES]>);
unsafe impl Sync for StratPool {}

static STRAT_POOL: StratPool = StratPool(core::cell::UnsafeCell::new([
    core::mem::MaybeUninit::uninit(), core::mem::MaybeUninit::uninit(),
    core::mem::MaybeUninit::uninit(), core::mem::MaybeUninit::uninit(),
    core::mem::MaybeUninit::uninit(), core::mem::MaybeUninit::uninit(),
    core::mem::MaybeUninit::uninit(), core::mem::MaybeUninit::uninit(),
]));

// ========================== PartialUpdate FFI ==========================

#[no_mangle]
pub unsafe extern "C" fn yas_sdm_pu_create(cfg: *const YasPuConfig) -> i32 {
    if cfg.is_null() {
        return -1;
    }
    let mut i = 0usize;
    while i < MAX_INSTANCES {
        if PU_POOL[i]
            .in_use
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
        {
            *PU_POOL[i].engine.get() = YasPuEngine::new(*cfg);
            return i as i32;
        }
        i += 1;
    }
    -1
}

#[no_mangle]
pub unsafe extern "C" fn yas_sdm_pu_destroy(handle: i32) {
    if handle >= 0 && (handle as usize) < MAX_INSTANCES {
        PU_POOL[handle as usize].in_use.store(false, Ordering::Release);
    }
}

#[no_mangle]
pub unsafe extern "C" fn yas_sdm_pu_reconfigure(handle: i32, cfg: *const YasPuConfig) {
    if handle >= 0 && (handle as usize) < MAX_INSTANCES && !cfg.is_null() {
        (*PU_POOL[handle as usize].engine.get()).reconfigure(*cfg);
    }
}

#[no_mangle]
pub unsafe extern "C" fn yas_sdm_pu_start(handle: i32, enable: u8) {
    if handle >= 0 && (handle as usize) < MAX_INSTANCES {
        (*PU_POOL[handle as usize].engine.get()).start(enable != 0);
    }
}

#[no_mangle]
pub unsafe extern "C" fn yas_sdm_pu_generate_roi(
    handle: i32,
    input: *const YasPuFrameIn,
    out: *mut YasPuOut,
) -> i32 {
    if handle < 0 || (handle as usize) >= MAX_INSTANCES || input.is_null() || out.is_null() {
        return abi::DisplayError_kErrorParameters;
    }
    let res = (*PU_POOL[handle as usize].engine.get()).generate_roi(&*input);
    *out = res;
    res.error
}

// ============================ Strategy FFI =============================

#[no_mangle]
pub unsafe extern "C" fn yas_sdm_strategy_create(cfg: *const YasStrategyConfig) -> i32 {
    if cfg.is_null() {
        return -1;
    }
    let mut i = 0usize;
    while i < MAX_INSTANCES {
        if STRAT_IN_USE[i]
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
        {
            let slots = &mut *STRAT_POOL.0.get();
            slots[i].write(YasStrategyEngine::new(*cfg));
            return i as i32;
        }
        i += 1;
    }
    -1
}

#[no_mangle]
pub unsafe extern "C" fn yas_sdm_strategy_destroy(handle: i32) {
    if handle >= 0 && (handle as usize) < MAX_INSTANCES {
        STRAT_IN_USE[handle as usize].store(false, Ordering::Release);
    }
}

#[no_mangle]
pub unsafe extern "C" fn yas_sdm_strategy_reconfigure(handle: i32, cfg: *const YasStrategyConfig) {
    if handle >= 0 && (handle as usize) < MAX_INSTANCES && !cfg.is_null() {
        let slots = &mut *STRAT_POOL.0.get();
        slots[handle as usize].assume_init_mut().reconfigure(*cfg);
    }
}

#[no_mangle]
pub unsafe extern "C" fn yas_sdm_strategy_start(
    handle: i32,
    frame: *const YasStrategyFrameIn,
    max_attempts: *mut u32,
) -> i32 {
    if handle < 0 || (handle as usize) >= MAX_INSTANCES || frame.is_null() || max_attempts.is_null() {
        return abi::DisplayError_kErrorParameters;
    }
    let slots = &mut *STRAT_POOL.0.get();
    slots[handle as usize].assume_init_mut().start(&*frame, &mut *max_attempts)
}

#[no_mangle]
pub unsafe extern "C" fn yas_sdm_strategy_next(
    handle: i32,
    frame: *const YasStrategyFrameIn,
    out: *mut YasStrategyPlanOut,
) -> i32 {
    if handle < 0 || (handle as usize) >= MAX_INSTANCES || frame.is_null() || out.is_null() {
        return abi::DisplayError_kErrorParameters;
    }
    let slots = &mut *STRAT_POOL.0.get();
    let plan = slots[handle as usize].assume_init_mut().next_strategy(&*frame);
    *out = plan;
    plan.error
}

#[no_mangle]
pub unsafe extern "C" fn yas_sdm_strategy_stop(
    handle: i32,
    frame: *const YasStrategyFrameIn,
    cached_fbt_out: *mut u8,
) -> i32 {
    if handle < 0 || (handle as usize) >= MAX_INSTANCES || frame.is_null() {
        return abi::DisplayError_kErrorParameters;
    }
    let mut cached = 0u8;
    let slots = &mut *STRAT_POOL.0.get();
    let err = slots[handle as usize].assume_init_mut().stop(&*frame, &mut cached);
    if !cached_fbt_out.is_null() {
        *cached_fbt_out = cached;
    }
    err
}

#[no_mangle]
pub unsafe extern "C" fn yas_sdm_strategy_purge(handle: i32) {
    if handle >= 0 && (handle as usize) < MAX_INSTANCES {
        let slots = &mut *STRAT_POOL.0.get();
        slots[handle as usize].assume_init_mut().purge();
    }
}

#[no_mangle]
pub unsafe extern "C" fn yas_sdm_strategy_reset(handle: i32, max_attempts: *mut u32) {
    if handle >= 0 && (handle as usize) < MAX_INSTANCES && !max_attempts.is_null() {
        let slots = &mut *STRAT_POOL.0.get();
        *max_attempts = slots[handle as usize].assume_init_mut().reset_strategy();
    }
}

#[no_mangle]
pub unsafe extern "C" fn yas_sdm_strategy_set_comp_state(
    handle: i32,
    comp_type: i32,
    enable: u8,
) -> i32 {
    if handle < 0 || (handle as usize) >= MAX_INSTANCES {
        return abi::DisplayError_kErrorParameters;
    }
    let slots = &mut *STRAT_POOL.0.get();
    slots[handle as usize]
        .assume_init_mut()
        .set_composition_state(comp_type, enable != 0)
}

#[no_mangle]
pub unsafe extern "C" fn yas_sdm_strategy_set_idle_timeout(
    handle: i32,
    active_ms: u32,
    inactive_ms: u32,
) {
    if handle >= 0 && (handle as usize) < MAX_INSTANCES {
        let slots = &mut *STRAT_POOL.0.get();
        slots[handle as usize]
            .assume_init_mut()
            .set_idle_timeout_ms(active_ms, inactive_ms);
    }
}

#[no_mangle]
pub unsafe extern "C" fn yas_sdm_strategy_get_stats(handle: i32, out: *mut YasStrategyStats) {
    if handle >= 0 && (handle as usize) < MAX_INSTANCES && !out.is_null() {
        let slots = &*STRAT_POOL.0.get();
        *out = slots[handle as usize].assume_init_ref().stats;
    }
}

// =============================== Precheck C ABI ========================

#[no_mangle]
pub unsafe extern "C" fn yas_sdm_precheck_run(
    hw: *const YasHwCoreCaps,
    disp: *const YasDispCaps,
    input: *const YasPrecheckIn,
    out: *mut YasPrecheckOut,
) {
    if hw.is_null() || disp.is_null() || input.is_null() || out.is_null() {
        return;
    }
    precheck::precheck_run(&*hw, &*disp, &*input, &mut *out);
}

// =============================== ResourceAlloc C ABI ===================

#[no_mangle]
pub unsafe extern "C" fn yas_sdm_resource_prepare(
    hw: *const YasHwCoreCaps,
    pipe_table: *const YasPipeTable,
    input: *const YasResPrepareIn,
    out: *mut YasResPrepareOut,
) -> i32 {
    if hw.is_null() || pipe_table.is_null() || input.is_null() || out.is_null() {
        return abi::DisplayError_kErrorParameters;
    }
    resource::resource_prepare(&*hw, &*pipe_table, &*input, &mut *out)
}

#[no_mangle]
pub unsafe extern "C" fn yas_sdm_validate_scaling(
    hw: *const YasHwCoreCaps,
    src_w: f32,
    src_h: f32,
    dst_w: f32,
    dst_h: f32,
    rotate90: u8,
    is_ubwc: u8,
    use_rotator_downscale: u8,
) -> i32 {
    if hw.is_null() {
        return abi::DisplayError_kErrorParameters;
    }
    resource::validate_scaling(
        &*hw,
        src_w,
        src_h,
        dst_w,
        dst_h,
        rotate90 != 0,
        is_ubwc != 0,
        use_rotator_downscale != 0,
    )
}

#[no_mangle]
pub extern "C" fn yas_sdm_compression_ratio(
    fmt: u32,
    is_solid_ubwc: u8,
    is_rotator_dst: u8,
    is_ubwc_v4: u8,
) -> f32 {
    resource::compression_ratio(
        fmt,
        is_solid_ubwc != 0,
        is_rotator_dst != 0,
        is_ubwc_v4 != 0,
    )
}

// =============================== Unit Tests ============================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::abi::*;
    use crate::rect::YasRect;
    use crate::strategy::*;

    fn onyx_cfg() -> YasStrategyConfig {
        YasStrategyConfig {
            display_id: 0,
            display_type: 0,
            mixer_w: 1280,
            mixer_h: 2772,
            fb_w: 1280,
            fb_h: 2772,
            max_blending_stages: 11,
            is_video_mode: 1,
            is_primary: 1,
            idle_fallback_policy: 1,
            idle_min_layers: 5,
            panel_flip_h: 0,
            panel_flip_v: 0,
            _pad: [0; 2],
        }
    }

    fn mk_layer(id: u64, dst: YasRect, flags: u32, opaque: bool) -> YasLayerIn {
        YasLayerIn {
            layer_id: id,
            src_rect: YasRect::new(0.0, 0.0, dst.width(), dst.height()),
            dst_rect: dst,
            flags: flags | LFLAG_VALID_FD,
            blending: if opaque { LayerBlending_kBlendingOpaque } else { LayerBlending_kBlendingPremultiplied },
            plane_alpha: 0xffff,
            transform_bits: 0,
            solid_fill_color: 0,
            geometry_changes: 0,
            update_mask: 0,
            initial_comp: LayerComposition_kCompositionSDE,
            frame_rate: 120,
            buffer_id: id * 100 + 1,
            handle_id: id * 1000 + 1,
            format: 12,
            buf_w: dst.width() as u32,
            buf_h: dst.height() as u32,
            _pad_l: 0,
        }
    }

    #[test]
    fn onyx_idle_4_layers_stays_sde_and_preserves_rc_mask() {
        let mut eng = YasStrategyEngine::new(onyx_cfg());
        let mut f = YasStrategyFrameIn::default();
        f.app_layer_count = 4;
        f.gpu_target_index = 4;
        f.max_layers = 11;
        f.idle_timeout = 1; // Idle! Stock Qualcomm fell StatusBar + Taskbar back to GPU!
        f.layers[0] = mk_layer(615, YasRect::new(0.0, 0.0, 1280.0, 2772.0), 0, true);
        f.layers[1] = mk_layer(581, YasRect::new(0.0, 0.0, 1280.0, 110.0), 0, false);
        f.layers[2] = mk_layer(612, YasRect::new(0.0, 2660.0, 1280.0, 2772.0), 0, false);
        f.layers[3] = mk_layer(574, YasRect::new(0.0, 0.0, 1280.0, 2772.0), LFLAG_MASK_LAYER | LFLAG_RC_HANDLED, false);

        let mut max_att = 0;
        assert_eq!(eng.start(&f, &mut max_att), DisplayError_kErrorNeedsValidate);
        let plan = eng.next_strategy(&f);
        assert_eq!(plan.error, DisplayError_kErrorNone);
        assert_eq!(plan.strategy_kind, STRAT_SDE_ONLY);
        assert_eq!(plan.has_gpu_layers, 0);
        assert_eq!(plan.hw_count, 3);
        assert_eq!(plan.layer_comp[0], LayerComposition_kCompositionSDE);
        assert_eq!(plan.layer_comp[1], LayerComposition_kCompositionSDE);
        assert_eq!(plan.layer_comp[2], LayerComposition_kCompositionSDE);
        // RC-handled mask reports kCompositionSDE (maps to DISPLAY_DECORATION 6/6) but is excluded from hw_indices (hw_count == 3)
        assert_eq!(plan.layer_comp[3], LayerComposition_kCompositionSDE);
        assert_eq!(eng.stats.idle_suppressed, 1);

        // Next identical frame must hit skip-validate!
        let mut cached_fbt = 0u8;
        assert_eq!(eng.stop(&f, &mut cached_fbt), DisplayError_kErrorNone);
        assert_eq!(cached_fbt & 1, 0);
        f.idle_timeout = 0;
        f.stack_flags |= SFLAG_ALLOW_SKIP_VALIDATE;
        assert_eq!(eng.start(&f, &mut max_att), DisplayError_kErrorNone);
        assert_eq!(eng.stats.skip_validate_hits, 1);

        // Missing fd on any non-solid-fill layer must block skip-validate (prevents 1-frame vanish)
        f.layers[1].flags &= !LFLAG_VALID_FD;
        assert_eq!(eng.start(&f, &mut max_att), DisplayError_kErrorNeedsValidate);
        f.layers[1].flags |= LFLAG_VALID_FD;

        // Buffer dimension change on SDE layer must block skip-validate
        f.layers[1].buf_h += 16;
        assert_eq!(eng.start(&f, &mut max_att), DisplayError_kErrorNeedsValidate);
    }

    #[test]
    fn cached_fbt_reuses_static_decor_mask_and_skips_validate() {
        let mut eng = YasStrategyEngine::new(onyx_cfg());
        let mut f = YasStrategyFrameIn::default();
        f.app_layer_count = 4;
        f.gpu_target_index = 4;
        f.max_layers = 11;
        f.stack_flags = SFLAG_FBT_VALID | SFLAG_ALLOW_SKIP_VALIDATE;
        f.fbt_sig = 0x1234_5678;
        f.layers[0] = mk_layer(15, YasRect::new(0.0, 0.0, 1280.0, 2772.0), LFLAG_UPDATING, true);
        f.layers[1] = mk_layer(10, YasRect::new(0.0, 0.0, 1280.0, 170.0), 0, false);
        f.layers[2] = mk_layer(12, YasRect::new(0.0, 2696.0, 1280.0, 2772.0), 0, false);
        // Non-RC A8 ScreenDecorHwcOverlay -> forced to GPU_TARGET once, then cached!
        f.layers[3] = mk_layer(
            3,
            YasRect::new(0.0, 0.0, 1280.0, 2772.0),
            LFLAG_MASK_LAYER | LFLAG_UNSUPPORTED_PRECHECK,
            false,
        );

        let mut max_att = 0;
        let mut cached = 0u8;
        // Frame 1: first time drawing GPU_TARGET -> needs refresh (cached == 0)
        assert_eq!(eng.start(&f, &mut max_att), DisplayError_kErrorNeedsValidate);
        let p1 = eng.next_strategy(&f);
        assert_eq!(p1.has_gpu_layers, 1);
        assert_eq!(p1.layer_comp[3], LayerComposition_kCompositionGPU);
        assert_eq!(eng.stop(&f, &mut cached), DisplayError_kErrorNone);
        assert_eq!(cached & 1, 0);

        // Frame 2: real GPU commit populated DisplayBase::cached_framebuffer_ -> hits cached_fbt == 1!
        f.stack_flags |= SFLAG_CACHED_FB_READY;
        assert_eq!(eng.start(&f, &mut max_att), DisplayError_kErrorNeedsValidate);
        let p2 = eng.next_strategy(&f);
        assert_eq!(p2.has_gpu_layers, 1);
        assert_eq!(eng.stop(&f, &mut cached), DisplayError_kErrorNone);
        assert_eq!(cached & 1, 1);
        assert_eq!(eng.stats.cached_fbt_hits, 1);

        // Frame 3: Settings keeps scrolling -> direct Skip-Validate (kErrorNone, 0% GPU, 0% Prepare)!
        assert_eq!(eng.start(&f, &mut max_att), DisplayError_kErrorNone);
        assert_eq!(eng.stats.skip_validate_hits, 1);

        // Frame 4: GPU layer buffer_id changes (even without LFLAG_UPDATING!) -> must refresh FBT!
        f.layers[3].buffer_id += 1;
        assert_eq!(eng.start(&f, &mut max_att), DisplayError_kErrorNeedsValidate);
        let _p4 = eng.next_strategy(&f);
        assert_eq!(eng.stop(&f, &mut cached), DisplayError_kErrorNone);
        assert_eq!(cached & 1, 0);

        // Frame 5: SFLAG_ANIMATING invalidates cached_fbt (StrategyImpl::NeedsFrameBufferRefresh parity)
        f.stack_flags |= SFLAG_ANIMATING;
        assert_eq!(eng.start(&f, &mut max_att), DisplayError_kErrorNeedsValidate);
        let _p5 = eng.next_strategy(&f);
        assert_eq!(eng.stop(&f, &mut cached), DisplayError_kErrorNone);
        assert_eq!(cached & 1, 0);
    }

    #[test]
    fn mixed_shade_blur_maintains_contiguous_gpu_band_z_order() {
        let mut eng = YasStrategyEngine::new(onyx_cfg());
        let mut f = YasStrategyFrameIn::default();
        f.app_layer_count = 5;
        f.gpu_target_index = 5;
        f.max_layers = 11;
        // 0: Wallpaper (SDE), 1: App (SDE), 2: ShadeBlur (SKIP -> GPU), 3: QS panel (translucent), 4: StatusBar (SKIP -> GPU)
        f.layers[0] = mk_layer(1, YasRect::new(0.0, 0.0, 1280.0, 2772.0), 0, true);
        f.layers[1] = mk_layer(2, YasRect::new(0.0, 100.0, 1280.0, 2600.0), LFLAG_UPDATING, false);
        f.layers[2] = mk_layer(3, YasRect::new(0.0, 0.0, 1280.0, 2772.0), LFLAG_SKIP | LFLAG_UPDATING, false);
        f.layers[3] = mk_layer(4, YasRect::new(40.0, 200.0, 1240.0, 1800.0), LFLAG_UPDATING, false);
        f.layers[4] = mk_layer(5, YasRect::new(0.0, 0.0, 1280.0, 110.0), LFLAG_SKIP, false);

        let mut max_att = 0;
        assert_eq!(eng.start(&f, &mut max_att), DisplayError_kErrorNeedsValidate);
        let plan = eng.next_strategy(&f);
        assert_eq!(plan.error, DisplayError_kErrorNone);
        assert_eq!(plan.strategy_kind, STRAT_MIXED_SMART);
        assert_eq!(plan.has_gpu_layers, 1);
        // Layers 0, 1 stay on SDE below FBT; layers 2, 3, 4 merge contiguously into FBT!
        assert_eq!(plan.layer_comp[0], LayerComposition_kCompositionSDE);
        assert_eq!(plan.layer_comp[1], LayerComposition_kCompositionSDE);
        assert_eq!(plan.layer_comp[2], LayerComposition_kCompositionGPU);
        assert_eq!(plan.layer_comp[3], LayerComposition_kCompositionGPU);
        assert_eq!(plan.layer_comp[4], LayerComposition_kCompositionGPU);
        assert_eq!(plan.hw_count, 3);
        assert_eq!(plan.hw_indices[0], 0);
        assert_eq!(plan.hw_indices[1], 1);
        assert_eq!(plan.hw_indices[2], 5); // GPU_TARGET at z=2
    }

    #[test]
    fn occlusion_culls_completely_covered_bottom_layer() {
        let mut eng = YasStrategyEngine::new(onyx_cfg());
        let mut f = YasStrategyFrameIn::default();
        f.app_layer_count = 2;
        f.gpu_target_index = 2;
        f.max_layers = 11;
        f.layers[0] = mk_layer(10, YasRect::new(0.0, 0.0, 1280.0, 2772.0), 0, true);
        f.layers[1] = mk_layer(20, YasRect::new(0.0, 0.0, 1280.0, 2772.0), LFLAG_UPDATING, true);

        let mut max_att = 0;
        eng.start(&f, &mut max_att);
        let plan = eng.next_strategy(&f);
        assert_eq!(plan.layer_comp[0], LayerComposition_kCompositionNone);
        assert_eq!(plan.layer_comp[1], LayerComposition_kCompositionSDE);
        assert_eq!(plan.hw_count, 1);
        assert_eq!(plan.hw_indices[0], 1);
    }

    #[test]
    fn retry_respects_contention_feedback_and_falls_back_cleanly() {
        let mut eng = YasStrategyEngine::new(onyx_cfg());
        let mut f = YasStrategyFrameIn::default();
        f.app_layer_count = 4;
        f.gpu_target_index = 4;
        f.max_layers = 4;
        f.layers[0] = mk_layer(1, YasRect::new(0.0, 0.0, 1280.0, 2772.0), LFLAG_HDR | LFLAG_YUV, true);
        f.layers[1] = mk_layer(2, YasRect::new(0.0, 0.0, 1280.0, 200.0), 0, false);
        f.layers[2] = mk_layer(3, YasRect::new(0.0, 2500.0, 1280.0, 2772.0), 0, false);
        f.layers[3] = mk_layer(4, YasRect::new(500.0, 500.0, 800.0, 800.0), LFLAG_FOD_PRESSED, false);

        let mut max_att = 0;
        eng.start(&f, &mut max_att);
        let p0 = eng.next_strategy(&f);
        assert_eq!(p0.strategy_kind, STRAT_SDE_ONLY);

        // Simulate ResourceImpl::Prepare failure with contention on layers 1 and 2
        f.contention_count = 2;
        f.contention_len = 2;
        f.contention_list[0] = 1;
        f.contention_list[1] = 2;
        let p1 = eng.next_strategy(&f);
        assert_eq!(p1.strategy_kind, STRAT_MIXED_SMART);
        // HDR video (0) and FOD (3) remain SDE; layers 1, 2 move to GPU!
        assert_eq!(p1.layer_comp[0], LayerComposition_kCompositionSDE);
        assert_eq!(p1.layer_comp[1], LayerComposition_kCompositionGPU);
        assert_eq!(p1.layer_comp[2], LayerComposition_kCompositionGPU);
        assert_eq!(p1.layer_comp[3], LayerComposition_kCompositionSDE);
        assert_eq!(p1.hw_count, 3);
    }

    #[test]
    fn partial_update_aligns_dirty_rect_and_video_mode_full_frame() {
        let mut cfg = YasPuConfig {
            mixer_w: 1280,
            mixer_h: 2772,
            panel_w: 1280,
            panel_h: 2772,
            fb_w: 1280,
            fb_h: 2772,
            split_left: 0,
            min_roi_w: 64,
            min_roi_h: 32,
            left_align: 8,
            width_align: 8,
            top_align: 4,
            height_align: 4,
            max_roi_count: 1,
            is_src_split: 1,
            is_device_split: 0,
            is_video_mode: 0,
            partial_update_supported: 1,
            needs_roi_merge: 0,
            flip_h: 0,
            flip_v: 0,
            _pad: 0,
        };
        let mut pu = YasPuEngine::new(cfg);
        let mut inp = YasPuFrameIn::default();
        inp.app_layer_count = 1;
        inp.layers[0].dst_rect = YasRect::new(13.0, 105.0, 210.0, 200.0);
        inp.layers[0].updating = 1;
        let out = pu.generate_roi(&inp);
        assert_eq!(out.error, DisplayError_kErrorNone);
        assert_eq!(out.is_full_frame, 0);
        assert_eq!(out.left_rois[0], YasRect::new(8.0, 104.0, 216.0, 200.0));

        // Video mode -> full frame
        cfg.is_video_mode = 1;
        pu.reconfigure(cfg);
        let out_vid = pu.generate_roi(&inp);
        assert_eq!(out_vid.is_full_frame, 1);
        assert_eq!(out_vid.left_rois[0], YasRect::new(0.0, 0.0, 1280.0, 2772.0));
    }

    #[test]
    fn precheck_flags_a8_mask_scaling_overflow_and_ranks_contention() {
        use crate::precheck::*;
        let mut hw = YasHwCoreCaps::default();
        hw.num_vig_pipe = 4;
        hw.num_dma_pipe = 4;
        hw.num_blending_stages = 11;
        hw.max_scale_up = 20;
        hw.max_scale_down = 4;
        hw.max_pipe_width = 2560;
        hw.max_pipe_width_dma = 2560;
        hw.max_scaler_pipe_width = 2560;
        hw.is_src_split = 1;
        hw.has_qseed3 = 1;
        hw.has_multirect = 1;
        // RGBA8888_UBWC (12) on VIG & DMA; A8 (29) NOT in SSPP format tables
        hw.vig_fmts.insert(12);
        hw.dma_fmts.insert(12);

        let disp = YasDispCaps {
            mixer_w: 1280,
            mixer_h: 2772,
            fb_w: 1280,
            fb_h: 2772,
            max_mixer_stages: 11,
            is_video_mode: 1,
            is_primary: 1,
            _pad: [0; 2],
        };

        // Case 1: 3 UBWC UI layers + 1 A8 ScreenDecorHwcOverlay -> only L[3] unsupported, 0 contention
        let mut pin = YasPrecheckIn::default();
        pin.app_layer_count = 4;
        for i in 0..3 {
            pin.layers[i] = YasPrecheckLayerIn {
                src_rect: YasRect::new(0.0, 0.0, 1280.0, 2772.0),
                dst_rect: YasRect::new(0.0, 0.0, 1280.0, 2772.0),
                format: 12,
                flags: if i == 0 { LFLAG_UPDATING } else { 0 },
                solid_fill_color: 0,
                buf_w: 1280,
                buf_h: 2784,
                transform_bits: 0,
                plane_alpha: 0xffff,
            };
        }
        pin.layers[3] = YasPrecheckLayerIn {
            src_rect: YasRect::new(0.0, 0.0, 1280.0, 2772.0),
            dst_rect: YasRect::new(0.0, 0.0, 1280.0, 2772.0),
            format: 29, // kFormatA8
            flags: LFLAG_MASK_LAYER,
            solid_fill_color: 0,
            buf_w: 1280,
            buf_h: 2772,
            transform_bits: 0,
            plane_alpha: 0xffff,
        };
        let mut out = YasPrecheckOut::default();
        precheck_run(&hw, &disp, &pin, &mut out);
        assert_eq!(out.unsupported_mask, 1u32 << 3);
        assert_eq!(out.contention_count, 0);

        // Case 2: 6 scaling layers (VIG supply = 4) -> contention_count == 2, non-empty ranking!
        let mut pin2 = YasPrecheckIn::default();
        pin2.app_layer_count = 6;
        for i in 0..6 {
            pin2.layers[i] = YasPrecheckLayerIn {
                src_rect: YasRect::new(0.0, 0.0, 1280.0, 1280.0),
                dst_rect: YasRect::new(0.0, 0.0, 640.0, 640.0), // 2x downscale -> needs VIG
                format: 12,
                flags: 0,
                solid_fill_color: 0,
                buf_w: 1280,
                buf_h: 1280,
                transform_bits: 0,
                plane_alpha: 0xffff,
            };
        }
        precheck_run(&hw, &disp, &pin2, &mut out);
        assert_eq!(out.unsupported_mask, 0);
        assert_eq!(out.contention_count, 2);
        assert_eq!(out.contention_len, 6);
    }

    #[test]
    fn resource_prepare_allocates_dma_first_and_respects_qos_floor() {
        use crate::precheck::YasHwCoreCaps;
        use crate::resource::*;
        let mut hw = YasHwCoreCaps::default();
        hw.num_vig_pipe = 4;
        hw.num_dma_pipe = 4;
        hw.max_pipe_width = 2560;
        hw.max_pipe_width_dma = 2560;
        hw.dma_fmts.insert(12);
        hw.vig_fmts.insert(12);
        hw.vig_fmts.insert(0x207); // YUV UBWC

        let mut pt = YasPipeTable::default();
        pt.count = 6;
        // 4 real DMA pipes + 2 real VIG pipes (descending IDs like SM8735)
        let defs = [
            (141, 3, PIPE_TYPE_DMA, SUBBLOCK_DMA),
            (137, 2, PIPE_TYPE_DMA, SUBBLOCK_DMA),
            (133, 1, PIPE_TYPE_DMA, SUBBLOCK_DMA),
            (129, 0, PIPE_TYPE_DMA, SUBBLOCK_DMA),
            (125, 3, PIPE_TYPE_VIG, SUBBLOCK_VIG),
            (121, 2, PIPE_TYPE_VIG, SUBBLOCK_VIG),
        ];
        for (idx, (id, pidx, ptype, sb)) in defs.iter().enumerate() {
            pt.pipes[idx] = YasHwPipeCap {
                pipe_id: *id,
                pipe_idx: *pidx,
                pipe_type: *ptype,
                sub_block_type: *sb,
                is_virtual: 0,
                block_sec_ui: 0,
            };
        }

        let mut inp = YasResPrepareIn::default();
        inp.hw_layer_count = 4;
        inp.default_qos.clock_hz = 200_000_000;
        inp.default_qos.core_ab_bps = 500_000_000;
        inp.layers[0] = YasResLayerIn {
            src_rect: YasRect::new(0.0, 0.0, 1280.0, 2772.0),
            dst_rect: YasRect::new(0.0, 0.0, 1280.0, 2772.0),
            format: 12,
            bpp_x2: 8,
            is_ubwc: 1,
            ..Default::default()
        };
        inp.layers[1] = YasResLayerIn {
            src_rect: YasRect::new(0.0, 0.0, 1280.0, 170.0),
            dst_rect: YasRect::new(0.0, 0.0, 1280.0, 170.0),
            format: 12,
            bpp_x2: 8,
            is_ubwc: 1,
            ..Default::default()
        };
        inp.layers[2] = YasResLayerIn {
            src_rect: YasRect::new(0.0, 0.0, 1280.0, 76.0),
            dst_rect: YasRect::new(0.0, 2696.0, 1280.0, 2772.0),
            format: 12,
            bpp_x2: 8,
            is_ubwc: 1,
            ..Default::default()
        };
        // YUV layer must pick VIG pipe (125)!
        inp.layers[3] = YasResLayerIn {
            src_rect: YasRect::new(0.0, 0.0, 1280.0, 720.0),
            dst_rect: YasRect::new(0.0, 200.0, 1280.0, 920.0),
            format: 0x207,
            flags: LFLAG_YUV,
            bpp_x2: 3,
            is_ubwc: 1,
            ..Default::default()
        };

        let mut out = YasResPrepareOut::default();
        assert_eq!(resource_prepare(&hw, &pt, &inp, &mut out), DisplayError_kErrorNone);
        assert_eq!(out.count, 4);
        assert_eq!(out.pipes[0].pipe_id, 141);
        assert_eq!(out.pipes[1].pipe_id, 137);
        assert_eq!(out.pipes[2].pipe_id, 133);
        assert_eq!(out.pipes[3].pipe_id, 125); // VIG!
        assert_eq!(out.qos.valid, 1);
        assert!(out.qos.clock_hz >= 450_000_000);
        assert!(out.qos.core_ab_bps >= inp.default_qos.core_ab_bps);
        assert!(out.qos.core_ib_bps >= out.qos.core_ab_bps);
    }

    #[test]
    fn validate_scaling_and_compression_ratio_match_sm8735() {
        use crate::precheck::YasHwCoreCaps;
        use crate::resource::{compression_ratio, validate_scaling};

        let mut hw = YasHwCoreCaps::default();
        hw.max_scale_up = 20;
        hw.max_scale_down = 4;
        hw.has_qseed3 = 1;
        hw.has_decimation = 1;
        hw.has_inline_rot = 1;
        hw.inrot_max_downscale = 2.2;
        hw.has_rotator = 1;

        // 1:1 unscaled -> OK
        assert_eq!(validate_scaling(&hw, 1280.0, 2772.0, 1280.0, 2772.0, false, true, false), DisplayError_kErrorNone);
        // 3.5x UBWC downscale -> OK (<= 4.0)
        assert_eq!(validate_scaling(&hw, 1400.0, 1400.0, 400.0, 400.0, false, true, false), DisplayError_kErrorNone);
        // 5x UBWC downscale without rotator -> NotSupported
        assert_eq!(validate_scaling(&hw, 2000.0, 2000.0, 400.0, 400.0, false, true, false), DisplayError_kErrorNotSupported);
        // 5x linear downscale with decimation -> OK
        assert_eq!(validate_scaling(&hw, 2000.0, 2000.0, 400.0, 400.0, false, false, false), DisplayError_kErrorNone);
        // 90-deg inline rot 2.5x downscale (> 2.2) -> NotSupported without rotator
        assert_eq!(validate_scaling(&hw, 1000.0, 2500.0, 1000.0, 1000.0, true, true, false), DisplayError_kErrorNotSupported);
        // 90-deg rot with offline rotator downscale -> OK
        assert_eq!(validate_scaling(&hw, 1000.0, 2500.0, 1000.0, 1000.0, true, true, true), DisplayError_kErrorNone);

        // Compression ratios (exact Ghidra parity)
        assert!((compression_ratio(0x0c, false, false, true) - 1.46).abs() < 1e-5);
        assert!((compression_ratio(0x0c, false, true, true) - 1.26).abs() < 1e-5);
        assert!((compression_ratio(0x207, false, false, true) - 1.26).abs() < 1e-5);
        assert!((compression_ratio(0x207, false, true, true) - 1.23).abs() < 1e-5);
        assert!((compression_ratio(0x0c, true, false, true) - 7.5).abs() < 1e-5);
        assert!((compression_ratio(0x0c, true, false, false) - 4.0).abs() < 1e-5);
        assert!((compression_ratio(0x01, false, false, true) - 1.0).abs() < 1e-5);
    }
}
