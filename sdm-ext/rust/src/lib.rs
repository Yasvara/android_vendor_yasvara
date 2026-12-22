//! Yasvara SDM Extension Rust Core (`#![no_std]`, zero external crates).
//!
//! Fixed-pool handle allocator (zero heap allocations even at creation time!):
//! up to 8 concurrent displays (`MAX_INSTANCES = 8`) backed by static slots.

#![cfg_attr(not(test), no_std)]

pub mod abi;
pub mod partial_update;
pub mod precheck;
pub mod prop_utils;
pub mod rect;
pub mod resource;
pub mod capabilities;
pub mod cwb;
pub mod qseed3;
pub mod strategy;
pub mod tonemap;

use core::sync::atomic::{AtomicBool, Ordering};
use partial_update::{YasPuConfig, YasPuEngine, YasPuFrameIn, YasPuOut};
use precheck::{YasDispCaps, YasHwCoreCaps, YasPrecheckIn, YasPrecheckOut};
use resource::{YasPipeTable, YasResPrepareIn, YasResPrepareOut};
use strategy::{YasStrategyConfig, YasStrategyEngine, YasStrategyFrameIn, YasStrategyPlanOut, YasStrategyStats};

#[cfg(all(not(test), feature = "standalone"))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    #[cfg(target_arch = "aarch64")]
    unsafe {
        core::arch::asm!("brk #1", options(noreturn));
    }
    #[cfg(not(target_arch = "aarch64"))]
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
    if handle >= 0
        && (handle as usize) < MAX_INSTANCES
        && !cfg.is_null()
        && PU_POOL[handle as usize].in_use.load(Ordering::Acquire)
    {
        (*PU_POOL[handle as usize].engine.get()).reconfigure(*cfg);
    }
}

#[no_mangle]
pub unsafe extern "C" fn yas_sdm_pu_start(handle: i32, enable: u8) {
    if handle >= 0
        && (handle as usize) < MAX_INSTANCES
        && PU_POOL[handle as usize].in_use.load(Ordering::Acquire)
    {
        (*PU_POOL[handle as usize].engine.get()).start(enable != 0);
    }
}

#[no_mangle]
pub unsafe extern "C" fn yas_sdm_pu_generate_roi(
    handle: i32,
    input: *const YasPuFrameIn,
    out: *mut YasPuOut,
) -> i32 {
    if handle < 0
        || (handle as usize) >= MAX_INSTANCES
        || input.is_null()
        || out.is_null()
        || !PU_POOL[handle as usize].in_use.load(Ordering::Acquire)
    {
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
    if handle >= 0
        && (handle as usize) < MAX_INSTANCES
        && !cfg.is_null()
        && STRAT_IN_USE[handle as usize].load(Ordering::Acquire)
    {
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
    if handle < 0
        || (handle as usize) >= MAX_INSTANCES
        || frame.is_null()
        || max_attempts.is_null()
        || !STRAT_IN_USE[handle as usize].load(Ordering::Acquire)
    {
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
    if handle < 0
        || (handle as usize) >= MAX_INSTANCES
        || frame.is_null()
        || out.is_null()
        || !STRAT_IN_USE[handle as usize].load(Ordering::Acquire)
    {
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
    if handle < 0
        || (handle as usize) >= MAX_INSTANCES
        || frame.is_null()
        || !STRAT_IN_USE[handle as usize].load(Ordering::Acquire)
    {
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
    if handle >= 0
        && (handle as usize) < MAX_INSTANCES
        && STRAT_IN_USE[handle as usize].load(Ordering::Acquire)
    {
        let slots = &mut *STRAT_POOL.0.get();
        slots[handle as usize].assume_init_mut().purge();
    }
}

#[no_mangle]
pub unsafe extern "C" fn yas_sdm_strategy_reset(handle: i32, max_attempts: *mut u32) {
    if handle >= 0
        && (handle as usize) < MAX_INSTANCES
        && !max_attempts.is_null()
        && STRAT_IN_USE[handle as usize].load(Ordering::Acquire)
    {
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
    if handle < 0
        || (handle as usize) >= MAX_INSTANCES
        || !STRAT_IN_USE[handle as usize].load(Ordering::Acquire)
    {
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
    if handle >= 0
        && (handle as usize) < MAX_INSTANCES
        && STRAT_IN_USE[handle as usize].load(Ordering::Acquire)
    {
        let slots = &mut *STRAT_POOL.0.get();
        slots[handle as usize]
            .assume_init_mut()
            .set_idle_timeout_ms(active_ms, inactive_ms);
    }
}

#[no_mangle]
pub unsafe extern "C" fn yas_sdm_strategy_get_stats(handle: i32, out: *mut YasStrategyStats) {
    if handle >= 0
        && (handle as usize) < MAX_INSTANCES
        && !out.is_null()
        && STRAT_IN_USE[handle as usize].load(Ordering::Acquire)
    {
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

#[no_mangle]
pub unsafe extern "C" fn yas_sdm_compute_default_qos(
    panel_w: u32,
    panel_h: u32,
    fps: u32,
    v_total: u32,
    h_total: u32,
    max_sde_clk: u32,
    ib_fudge_x100: u32,
    out: *mut resource::YasQosData,
) -> i32 {
    if out.is_null() {
        return abi::DisplayError_kErrorParameters;
    }
    resource::compute_default_qos(
        panel_w,
        panel_h,
        fps,
        v_total,
        h_total,
        max_sde_clk,
        ib_fudge_x100,
        &mut *out,
    )
}

#[no_mangle]
pub unsafe extern "C" fn yas_sdm_is_rotator_format(hw: *const YasHwCoreCaps, fmt: u32) -> u8 {
    if hw.is_null() {
        return 0;
    }
    if resource::is_rotator_format(&*hw, fmt) { 1 } else { 0 }
}

// =============================== Capabilities C ABI ====================

#[no_mangle]
pub unsafe extern "C" fn yas_sdm_default_caps_from_hw(has_hdr: u8, has_dv: u8) -> u32 {
    capabilities::default_caps_from_hw(has_hdr != 0, has_dv != 0)
}

#[no_mangle]
pub unsafe extern "C" fn yas_sdm_get_capability(
    hw_cap_flags: u32,
    capability: i32,
    support_out: *mut u8,
) -> i32 {
    if support_out.is_null() {
        return abi::DisplayError_kErrorParameters;
    }
    capabilities::get_capability(hw_cap_flags, capability, &mut *support_out)
}

// =============================== QSEED3 & Color C ABI ==================

#[no_mangle]
pub unsafe extern "C" fn yas_sdm_compute_qseed3(
    src_w: f32,
    src_h: f32,
    dst_w: f32,
    dst_h: f32,
    is_yuv420: u8,
    out: *mut qseed3::YasScaleOut,
) -> i32 {
    if out.is_null() {
        return abi::DisplayError_kErrorParameters;
    }
    qseed3::compute_qseed3(src_w, src_h, dst_w, dst_h, is_yuv420 != 0, &mut *out)
}

#[no_mangle]
pub unsafe extern "C" fn yas_sdm_classify_color_pipeline(layer: *const tonemap::YasColorLayerIn) -> u8 {
    if layer.is_null() {
        return tonemap::COLOR_PIPE_NONE;
    }
    tonemap::classify_color_pipeline(&*layer)
}

// =============================== CWB Engine C ABI ======================

struct CwbSlot {
    in_use: AtomicBool,
    lock: AtomicBool,
    engine: core::cell::UnsafeCell<cwb::YasCwbEngine>,
}
unsafe impl Sync for CwbSlot {}

impl CwbSlot {
    #[inline]
    fn with_lock<R>(&self, f: impl FnOnce(&mut cwb::YasCwbEngine) -> R) -> R {
        while self
            .lock
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
        // SAFETY: Exclusive access guaranteed by `self.lock`.
        let res = f(unsafe { &mut *self.engine.get() });
        self.lock.store(false, Ordering::Release);
        res
    }
}

static CWB_SLOT: CwbSlot = CwbSlot {
    in_use: AtomicBool::new(false),
    lock: AtomicBool::new(false),
    engine: core::cell::UnsafeCell::new(cwb::YasCwbEngine::new()),
};

#[no_mangle]
pub unsafe extern "C" fn yas_sdm_cwb_init(wb_ids: *const i32, count: u32) -> i32 {
    let mut ids = [0i32; cwb::WB_MAX_CONNECTORS];
    let n = (count as usize).min(cwb::WB_MAX_CONNECTORS);
    if !wb_ids.is_null() && n > 0 {
        let mut i = 0usize;
        while i < n {
            ids[i] = *wb_ids.add(i);
            i += 1;
        }
    }
    CWB_SLOT.with_lock(|eng| eng.init(&ids[..n]));
    CWB_SLOT.in_use.store(true, Ordering::Release);
    abi::DisplayError_kErrorNone
}

#[no_mangle]
pub unsafe extern "C" fn yas_sdm_cwb_enqueue(req: *const cwb::YasCwbRequest) -> i32 {
    if req.is_null() || !CWB_SLOT.in_use.load(Ordering::Acquire) {
        return abi::DisplayError_kErrorParameters;
    }
    CWB_SLOT.with_lock(|eng| eng.enqueue(&*req))
}

#[no_mangle]
pub unsafe extern "C" fn yas_sdm_cwb_has_pending(display_id: u32) -> u8 {
    if !CWB_SLOT.in_use.load(Ordering::Acquire) {
        return 0;
    }
    if CWB_SLOT.with_lock(|eng| eng.has_pending(display_id)) { 1 } else { 0 }
}

#[no_mangle]
pub unsafe extern "C" fn yas_sdm_cwb_teardown(display_id: u32) -> u8 {
    if !CWB_SLOT.in_use.load(Ordering::Acquire) {
        return 0;
    }
    if CWB_SLOT.with_lock(|eng| eng.teardown(display_id)) { 1 } else { 0 }
}


#[no_mangle]
pub unsafe extern "C" fn yas_sdm_compute_qseed3_ex(
    src_w: f32,
    src_h: f32,
    dst_w: f32,
    dst_h: f32,
    is_yuv420: u8,
    use_4tap_separable: u8,
    out: *mut qseed3::YasScaleOut,
) -> i32 {
    if out.is_null() {
        return abi::DisplayError_kErrorParameters;
    }
    qseed3::compute_qseed3_ex(
        src_w,
        src_h,
        dst_w,
        dst_h,
        is_yuv420 != 0,
        use_4tap_separable != 0,
        &mut *out,
    )
}

#[no_mangle]
pub unsafe extern "C" fn yas_sdm_compute_qseed3_spec0(
    cfg: *const qseed3::YasQseed3ConfigIn,
    out: *mut qseed3::YasScaleOut,
) -> i32 {
    if cfg.is_null() || out.is_null() {
        return abi::DisplayError_kErrorParameters;
    }
    qseed3::compute_qseed3_spec0(&*cfg, &mut *out)
}

#[no_mangle]
pub unsafe extern "C" fn yas_sdm_compute_qseed3_dual_pipe(
    cfg: *const qseed3::YasQseed3ConfigIn,
    split_dst_w: u32,
    left_out: *mut qseed3::YasScaleOut,
    right_out: *mut qseed3::YasScaleOut,
    left_roi_w_out: *mut u32,
    right_roi_x_out: *mut u32,
    right_roi_w_out: *mut u32,
) -> i32 {
    if cfg.is_null()
        || left_out.is_null()
        || right_out.is_null()
        || left_roi_w_out.is_null()
        || right_roi_x_out.is_null()
        || right_roi_w_out.is_null()
    {
        return abi::DisplayError_kErrorParameters;
    }
    qseed3::compute_qseed3_dual_pipe(
        &*cfg,
        split_dst_w,
        &mut *left_out,
        &mut *right_out,
        &mut *left_roi_w_out,
        &mut *right_roi_x_out,
        &mut *right_roi_w_out,
    )
}

#[no_mangle]
pub unsafe extern "C" fn yas_sdm_qseed3_ratio_separation(
    src_dim: u32,
    dst_dim: u32,
    max_scaler_downscale: u32,
    post_dec_out: *mut u32,
) -> u8 {
    let (dec, post) = qseed3::ratio_separation_qseed3(src_dim, dst_dim, max_scaler_downscale);
    if !post_dec_out.is_null() {
        *post_dec_out = post;
    }
    dec
}

#[no_mangle]
pub unsafe extern "C" fn yas_sdm_qseed3_get_lut_config(
    qseed3_ver: u8,
    out: *mut qseed3::YasScaleLutOut,
) -> i32 {
    if out.is_null() {
        return abi::DisplayError_kErrorParameters;
    }
    qseed3::get_scale_lut_config(qseed3_ver, &mut *out)
}

#[no_mangle]
pub unsafe extern "C" fn yas_sdm_qseed3_separable_lut_4tap(out_lut: *mut i16, cap: u32) -> u32 {
    if out_lut.is_null() || (cap as usize) < qseed3::QSEED3_SEP_LUT_LEN {
        return 0;
    }
    core::ptr::copy_nonoverlapping(
        qseed3::QSEED3_CATMULL_ROM_4TAP_LUT.as_ptr(),
        out_lut,
        qseed3::QSEED3_SEP_LUT_LEN,
    );
    qseed3::QSEED3_SEP_LUT_LEN as u32
}

#[no_mangle]
pub unsafe extern "C" fn yas_sdm_build_hdr10_static_tonemap(
    target_gamut: u8,
    max_cll_nits: u32,
    panel_peak_nits: u32,
    out: *mut tonemap::YasHdr10TonemapOut,
) -> i32 {
    if out.is_null() {
        return abi::DisplayError_kErrorParameters;
    }
    tonemap::build_hdr10_static_tonemap(target_gamut, max_cll_nits, panel_peak_nits, &mut *out);
    abi::DisplayError_kErrorNone
}

// ============================= SdmPropUtils C ABI =======================

#[no_mangle]
pub unsafe extern "C" fn yas_sdm_prop_utils_init(cfg: *const prop_utils::YasPropUtilsConfig) {
    if !cfg.is_null() {
        prop_utils::init_prop_utils(&*cfg);
    }
}

#[no_mangle]
pub extern "C" fn yas_sdm_prop_utils_needs_scaling(
    src_w: u32,
    src_h: u32,
    dst_w: u32,
    dst_h: u32,
    rot90: u8,
    is_yuv: u8,
) -> u8 {
    if prop_utils::needs_scaling(src_w, src_h, dst_w, dst_h, rot90 != 0, is_yuv != 0) {
        1
    } else {
        0
    }
}

#[no_mangle]
pub extern "C" fn yas_sdm_prop_utils_validate_dimensions(
    src_w: u32,
    src_h: u32,
    dst_w: u32,
    dst_h: u32,
    rot90: u8,
    is_rotator: u8,
) -> u8 {
    if prop_utils::validate_dimensions(src_w, src_h, dst_w, dst_h, rot90 != 0, is_rotator != 0) {
        1
    } else {
        0
    }
}

#[no_mangle]
pub extern "C" fn yas_sdm_prop_utils_is_rotation_needed(rot_deg: u32) -> u8 {
    if prop_utils::is_rotation_needed(rot_deg) { 1 } else { 0 }
}

#[no_mangle]
pub extern "C" fn yas_sdm_prop_utils_is_decimation_disabled() -> u8 {
    if prop_utils::is_decimation_disabled() { 1 } else { 0 }
}

#[no_mangle]
pub unsafe extern "C" fn yas_sdm_cwb_register_display(display_id: u32, display_type: u8) -> i32 {
    if !CWB_SLOT.in_use.load(Ordering::Acquire) {
        return abi::DisplayError_kErrorNotSupported;
    }
    CWB_SLOT.with_lock(|eng| eng.register_display(display_id, display_type))
}

#[no_mangle]
pub unsafe extern "C" fn yas_sdm_cwb_unregister_display(display_id: u32) -> i32 {
    if !CWB_SLOT.in_use.load(Ordering::Acquire) {
        return abi::DisplayError_kErrorNone;
    }
    CWB_SLOT.with_lock(|eng| eng.unregister_display(display_id))
}

#[no_mangle]
pub unsafe extern "C" fn yas_sdm_cwb_set_secure_camera(display_id: u32, enabled: u8) {
    if CWB_SLOT.in_use.load(Ordering::Acquire) {
        CWB_SLOT.with_lock(|eng| eng.set_secure_camera(display_id, enabled != 0));
    }
}

#[no_mangle]
pub unsafe extern "C" fn yas_sdm_cwb_dequeue(
    display_id: u32,
    out_req: *mut cwb::YasCwbRequest,
    out_wb_id: *mut i32,
) -> i32 {
    if out_req.is_null() || out_wb_id.is_null() || !CWB_SLOT.in_use.load(Ordering::Acquire) {
        return abi::DisplayError_kErrorParameters;
    }
    CWB_SLOT.with_lock(|eng| eng.dequeue_for_commit(display_id, &mut *out_req, &mut *out_wb_id))
}

#[no_mangle]
pub unsafe extern "C" fn yas_sdm_cwb_release_wb(wb_id: i32) {
    if CWB_SLOT.in_use.load(Ordering::Acquire) {
        CWB_SLOT.with_lock(|eng| eng.release_wb(wb_id));
    }
}

#[no_mangle]
pub unsafe extern "C" fn yas_sdm_cwb_get_wb_attached(display_id: u32) -> i32 {
    if !CWB_SLOT.in_use.load(Ordering::Acquire) {
        return -1;
    }
    CWB_SLOT.with_lock(|eng| eng.attached_wb(display_id))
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
        // With 11 pipes available, static layers 1 and 2 must remain on SDE rather than being
        // greedily absorbed into GPU_TARGET alongside the top overlay.
        assert_eq!(eng.start(&f, &mut max_att), DisplayError_kErrorNeedsValidate);
        let p1 = eng.next_strategy(&f);
        assert_eq!(p1.has_gpu_layers, 1);
        assert_eq!(p1.layer_comp[0], LayerComposition_kCompositionSDE);
        assert_eq!(p1.layer_comp[1], LayerComposition_kCompositionSDE);
        assert_eq!(p1.layer_comp[2], LayerComposition_kCompositionSDE);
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
    fn cached_fbt_allows_static_a8_overlay_without_mask_layer_flag() {
        let mut eng = YasStrategyEngine::new(onyx_cfg());
        let mut f = YasStrategyFrameIn::default();
        f.app_layer_count = 2;
        f.gpu_target_index = 2;
        f.max_layers = 11;
        f.stack_flags = SFLAG_FBT_VALID | SFLAG_ALLOW_SKIP_VALIDATE;
        f.fbt_sig = 0xabcd_ef01;
        f.layers[0] = mk_layer(15, YasRect::new(0.0, 0.0, 1280.0, 2772.0), LFLAG_UPDATING, true);
        f.layers[1] = mk_layer(
            3,
            YasRect::new(0.0, 0.0, 1280.0, 2772.0),
            LFLAG_UNSUPPORTED_PRECHECK,
            false,
        );
        f.layers[1].format = 29; // kFormatA8 without LFLAG_MASK_LAYER

        let mut max_att = 0;
        let mut cached = 0u8;
        assert_eq!(eng.start(&f, &mut max_att), DisplayError_kErrorNeedsValidate);
        let _p1 = eng.next_strategy(&f);
        assert_eq!(eng.stop(&f, &mut cached), DisplayError_kErrorNone);
        assert_eq!(cached & 1, 0);

        f.stack_flags |= SFLAG_CACHED_FB_READY;
        assert_eq!(eng.start(&f, &mut max_att), DisplayError_kErrorNeedsValidate);
        let _p2 = eng.next_strategy(&f);
        assert_eq!(eng.stop(&f, &mut cached), DisplayError_kErrorNone);
        assert_eq!(cached & 1, 1);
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
    fn zero_alpha_planner_covered_layers_are_culled_for_sde_only() {
        let mut eng = YasStrategyEngine::new(onyx_cfg());
        let mut f = YasStrategyFrameIn::default();
        f.app_layer_count = 5;
        f.gpu_target_index = 5;
        f.max_layers = 11;
        // z=0 scrolling chat app, z=1 Planner CachedSet, z=2..4 alpha=0 covered overlays
        f.layers[0] = mk_layer(1624, YasRect::new(0.0, 0.0, 1280.0, 2772.0), LFLAG_UPDATING, true);
        f.layers[1] = mk_layer(1627, YasRect::new(0.0, 0.0, 1280.0, 2772.0), 0, false);
        for (idx, lid) in [(2usize, 1622u64), (3, 1476), (4, 1475)] {
            let mut l = mk_layer(lid, YasRect::new(0.0, 0.0, 1280.0, 2772.0), 0, false);
            l.src_rect = YasRect::new(0.0, 0.0, 1280.0, 170.0);
            l.plane_alpha = 0;
            f.layers[idx] = l;
        }

        let mut max_att = 0;
        eng.start(&f, &mut max_att);
        let plan = eng.next_strategy(&f);
        assert_eq!(plan.strategy_kind, STRAT_SDE_ONLY);
        assert_eq!(plan.has_gpu_layers, 0);
        assert_eq!(plan.layer_comp[0], LayerComposition_kCompositionSDE);
        assert_eq!(plan.layer_comp[1], LayerComposition_kCompositionSDE);
        assert_eq!(plan.layer_comp[2], LayerComposition_kCompositionNone);
        assert_eq!(plan.layer_comp[3], LayerComposition_kCompositionNone);
        assert_eq!(plan.layer_comp[4], LayerComposition_kCompositionNone);
        assert_eq!(plan.hw_count, 2);
        assert_eq!(plan.hw_indices[0], 0);
        assert_eq!(plan.hw_indices[1], 1);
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

    #[test]
    fn capabilities_o1_bitmask_matches_sm8735_hdr() {
        use crate::capabilities::{default_caps_from_hw, get_capability};
        use crate::abi::{
            DisplayError_kErrorNone, DisplayError_kErrorNotSupported,
            FeatureCapability_kDolbyVisionCapability, FeatureCapability_kHDR10Capability,
            FeatureCapability_kHDR10PlusCapability,
        };
        let caps = default_caps_from_hw(true, false);
        let mut sup = 0u8;
        assert_eq!(get_capability(caps, FeatureCapability_kHDR10Capability, &mut sup), DisplayError_kErrorNone);
        assert_eq!(sup, 1);
        assert_eq!(get_capability(caps, FeatureCapability_kHDR10PlusCapability, &mut sup), DisplayError_kErrorNone);
        assert_eq!(sup, 1);
        assert_eq!(get_capability(caps, FeatureCapability_kDolbyVisionCapability, &mut sup), DisplayError_kErrorNone);
        assert_eq!(sup, 0);
        assert_eq!(get_capability(caps, 999, &mut sup), DisplayError_kErrorNotSupported);
    }

    #[test]
    fn default_qos_computes_non_zero_floor_without_orig() {
        use crate::resource::{compute_default_qos, YasQosData};
        use crate::abi::DisplayError_kErrorNone;
        let mut qos = YasQosData::default();
        assert_eq!(compute_default_qos(1280, 2772, 120, 2848, 1370, 0, 125, &mut qos), DisplayError_kErrorNone);
        assert_eq!(qos.valid, 1);
        assert!(qos.clock_hz > 400_000_000);
        assert!(qos.core_ab_bps > 4_000_000_000);
        assert!(qos.core_ib_bps > qos.core_ab_bps);
        assert_eq!(qos.ubwc_clock_hz, qos.clock_hz);
    }

    #[test]
    fn cwb_engine_queues_and_preempts_wb_by_priority() {
        use crate::cwb::{YasCwbEngine, YasCwbRequest, WB_USAGE_CWB_EXTERNAL, WB_USAGE_CWB_INTERNAL, WB_USAGE_WFD};
        use crate::abi::DisplayError_kErrorNone;
        let mut eng = YasCwbEngine::new();
        eng.init(&[101]);
        assert_eq!(eng.register_display(0, 0), DisplayError_kErrorNone);
        assert_eq!(eng.register_display(1, 1), DisplayError_kErrorNone);

        let mut req = YasCwbRequest::default();
        req.req_id = 42;
        req.display_id = 0;
        req.client = WB_USAGE_CWB_INTERNAL;
        assert_eq!(eng.enqueue(&req), DisplayError_kErrorNone);
        assert!(eng.has_pending(0));

        let mut out_req = YasCwbRequest::default();
        let mut wb = -1;
        assert_eq!(eng.dequeue_for_commit(0, &mut out_req, &mut wb), DisplayError_kErrorNone);
        assert_eq!(out_req.req_id, 42);
        assert_eq!(wb, 101);
        assert!(!eng.has_pending(0));

        // Higher-priority WFD preempts CWB_INTERNAL
        assert_eq!(eng.acquire_wb(1, WB_USAGE_WFD), 101);
        // Lower-priority CWB_EXTERNAL cannot preempt WFD
        assert_eq!(eng.acquire_wb(0, WB_USAGE_CWB_EXTERNAL), -1);
        eng.release_wb(101);
        assert_eq!(eng.acquire_wb(0, WB_USAGE_CWB_EXTERNAL), 101);
        assert!(eng.teardown(0));
    }

    #[test]
    fn qseed3_statusbar_unscaled_and_wallpaper_scaled_blend_cfg() {
        use crate::abi::DisplayError_kErrorNone;
        use crate::qseed3::{compute_qseed3, YasScaleOut};

        // VRI[StatusBar]#2: 1280x170 -> 1280x170 (unscaled DMA, harus full zeroed)
        let mut sb = YasScaleOut::default();
        assert_eq!(
            compute_qseed3(1280.0, 170.0, 1280.0, 170.0, false, &mut sb),
            DisplayError_kErrorNone
        );
        assert_eq!(sb.enable_scale, 0);
        assert_eq!(sb.blend_cfg, 0);

        // Wallpaper#0: 1141x2471 -> 1280x2772 (scaled VIG, bilinear -> blend_cfg 0, ext == src)
        let mut wp = YasScaleOut::default();
        assert_eq!(
            compute_qseed3(1141.0, 2471.0, 1280.0, 2772.0, false, &mut wp),
            DisplayError_kErrorNone
        );
        assert_eq!(wp.enable_scale, 1);
        assert_eq!(wp.blend_cfg, 0);
        assert_eq!(wp.planes[0].left_ext, 1141);
        assert_eq!(wp.planes[0].top_ext, 2471);
        assert_eq!(wp.planes[0].left_rpt, 0);
        assert_eq!(wp.planes[0].top_rpt, 0);
        assert_eq!(wp.planes[0].preload_x, 6);
        assert_eq!(wp.planes[0].preload_y, 2);
    }

    #[test]
    fn qseed3_pixel_extension_satisfies_sde_plane_validate_scaler_v2() {
        use crate::abi::DisplayError_kErrorNone;
        use crate::qseed3::{compute_qseed3, YasScaleOut};

        // Kasus persis dmesg_black.txt: plane121 crop 1141x2471 (src 1536x2720) -> 1280x2772
        let mut sc = YasScaleOut::default();
        assert_eq!(
            compute_qseed3(1141.0, 2471.0, 1280.0, 2772.0, false, &mut sc),
            DisplayError_kErrorNone
        );
        let p0 = sc.planes[0];
        // Kontrak kernel: num_ext_pxls_lr == src + left_ftch + right_ftch; overfetch=0 -> == src
        assert_eq!(p0.left_ext, 1141);
        assert_eq!(p0.top_ext, 2471);

        // Kasus persis plane83: crop 1280x2771 (src 1280x2784) -> 1280x2772 (vertical-only scale)
        let mut sc2 = YasScaleOut::default();
        assert_eq!(
            compute_qseed3(1280.0, 2771.0, 1280.0, 2772.0, false, &mut sc2),
            DisplayError_kErrorNone
        );
        let q0 = sc2.planes[0];
        assert_eq!(q0.left_ext, 1280);
        assert_eq!(q0.top_ext, 2771);

        // Chroma 4:2:0 plane: kernel meng-halve src chroma sebelum fetch
        let mut sc3 = YasScaleOut::default();
        assert_eq!(
            compute_qseed3(1920.0, 1080.0, 1280.0, 720.0, true, &mut sc3),
            DisplayError_kErrorNone
        );
        let u1 = sc3.planes[1];
        assert_eq!(u1.left_ext, u1.src_width as i32);
        assert_eq!(u1.top_ext, u1.src_height as i32);
    }

    #[test]
    fn qseed3_and_tonemap_handle_scaled_sdr_yuv_and_source_split_inline_rot() {
        use crate::qseed3::{compute_qseed3, YasScaleOut};
        use crate::tonemap::{
            classify_color_pipeline, YasColorLayerIn, YasToneMapCache,
            COLOR_PIPE_HDR_TONEMAP, COLOR_PIPE_NONE, PRIMARIES_BT2020, PRIMARIES_BT709_5,
            TRANSFER_SMPTE_170M, TRANSFER_SMPTE_ST2084, TRANSFER_SRGB,
        };
        use crate::resource::{
            resource_prepare, YasHwPipeCap, YasPipeTable, YasResLayerIn, YasResPrepareIn,
            YasResPrepareOut, PIPE_TYPE_DMA, PIPE_TYPE_VIG, SUBBLOCK_DMA, SUBBLOCK_VIG,
        };
        use crate::precheck::YasHwCoreCaps;
        use crate::rect::YasRect;
        use crate::strategy::LFLAG_YUV;
        use crate::abi::DisplayError_kErrorNone;

        // 1. QSEED3 1080p YUV420 -> 1280x720 downscale
        let mut sc = YasScaleOut::default();
        assert_eq!(compute_qseed3(1920.0, 1080.0, 1280.0, 720.0, true, &mut sc), DisplayError_kErrorNone);
        assert_eq!(sc.enable_scale, 1);
        assert_eq!(sc.planes[0].src_width, 1920);
        assert_eq!(sc.planes[1].src_width, 960); // 4:2:0 chroma halved
        assert!(sc.planes[0].phase_step_x > (1 << 21)); // downscale > 1.0

        // 2. ToneMap classification + LRU cache
        let mut sdr_yuv = YasColorLayerIn::default();
        sdr_yuv.layer_id = 77;
        sdr_yuv.is_yuv = 1;
        sdr_yuv.src_primaries = PRIMARIES_BT709_5;
        sdr_yuv.src_transfer = TRANSFER_SMPTE_170M;
        sdr_yuv.blend_primaries = PRIMARIES_BT709_5;
        sdr_yuv.blend_transfer = TRANSFER_SRGB;
        sdr_yuv.layer_brightness = 1.0;
        let mut cache = YasToneMapCache::new();
        let (k1, hit1) = cache.lookup_or_classify(&sdr_yuv);
        assert_eq!(k1, COLOR_PIPE_NONE);
        assert!(!hit1);
        let (k2, hit2) = cache.lookup_or_classify(&sdr_yuv);
        assert_eq!(k2, COLOR_PIPE_NONE);
        assert!(hit2);

        let mut hdr = sdr_yuv;
        hdr.src_primaries = PRIMARIES_BT2020;
        hdr.src_transfer = TRANSFER_SMPTE_ST2084;
        assert_eq!(classify_color_pipeline(&hdr), COLOR_PIPE_HDR_TONEMAP);

        // 3. Source-split wide layer (>2560px) + inline-rot layer in resource_prepare
        let mut hw = YasHwCoreCaps::default();
        hw.max_pipe_width = 2560;
        hw.max_pipe_width_dma = 2560;
        hw.max_scaler_pipe_width = 2560;
        hw.max_scale_up = 20;
        hw.max_scale_down = 4;
        hw.is_src_split = 1;
        hw.has_qseed3 = 1;
        hw.has_inline_rot = 1;
        hw.inrot_max_downscale = 2.2;

        let mut pt = YasPipeTable::default();
        pt.count = 4;
        pt.pipes[0] = YasHwPipeCap { pipe_id: 100, pipe_idx: 0, pipe_type: PIPE_TYPE_VIG, sub_block_type: SUBBLOCK_VIG, is_virtual: 0, block_sec_ui: 0 };
        pt.pipes[1] = YasHwPipeCap { pipe_id: 101, pipe_idx: 1, pipe_type: PIPE_TYPE_VIG, sub_block_type: SUBBLOCK_VIG, is_virtual: 0, block_sec_ui: 0 };
        pt.pipes[2] = YasHwPipeCap { pipe_id: 102, pipe_idx: 2, pipe_type: PIPE_TYPE_VIG, sub_block_type: SUBBLOCK_VIG, is_virtual: 0, block_sec_ui: 0 };
        pt.pipes[3] = YasHwPipeCap { pipe_id: 200, pipe_idx: 3, pipe_type: PIPE_TYPE_DMA, sub_block_type: SUBBLOCK_DMA, is_virtual: 0, block_sec_ui: 0 };

        let mut pin = YasResPrepareIn::default();
        pin.mixer_w = 3840;
        pin.mixer_h = 2160;
        pin.hw_layer_count = 2;
        // Layer 0: 3840x2160 YUV -> needs dual-pipe source split (2 VIG pipes) + QSEED3
        pin.layers[0] = YasResLayerIn {
            src_rect: YasRect::new(0.0, 0.0, 3840.0, 2160.0),
            dst_rect: YasRect::new(0.0, 0.0, 3840.0, 2160.0),
            format: 0x207,
            flags: LFLAG_YUV,
            bpp_x2: 3,
            is_ubwc: 1,
            ..Default::default()
        };
        // Layer 1: 1080x1920 rotated 90 deg -> 1920x1080 inline rotator (1 VIG pipe)
        pin.layers[1] = YasResLayerIn {
            src_rect: YasRect::new(0.0, 0.0, 1080.0, 1920.0),
            dst_rect: YasRect::new(0.0, 0.0, 1920.0, 1080.0),
            format: 0x00c,
            transform_bits: 4,
            bpp_x2: 8,
            is_ubwc: 1,
            ..Default::default()
        };

        let mut pout = YasResPrepareOut::default();
        assert_eq!(resource_prepare(&hw, &pt, &pin, &mut pout), DisplayError_kErrorNone);
        assert_eq!(pout.count, 2);
        assert_eq!(pout.pipes[0].has_right_pipe, 1);
        assert_eq!(pout.pipes[0].scale_valid, 1);
        assert_eq!(pout.pipes[0].right_scale_valid, 1);
        assert_eq!(pout.pipes[1].use_inline_rot, 1);
        assert!(pout.qos.rot_prefill_bw_bps > 0);
        assert!(pout.qos.rot_clock_hz > 0);
    }

    #[test]
    fn qseed3_4tap_separable_lut_unity_and_upscale() {
        use crate::qseed3::*;
        // Verify all 33 phases sum to exact 512 (Q1.9 unity DC gain)
        for p in 0..QSEED3_SEP_PHASES {
            let b = p * QSEED3_SEP_TAPS;
            let sum: i32 = QSEED3_CATMULL_ROM_4TAP_LUT[b] as i32
                + QSEED3_CATMULL_ROM_4TAP_LUT[b + 1] as i32
                + QSEED3_CATMULL_ROM_4TAP_LUT[b + 2] as i32
                + QSEED3_CATMULL_ROM_4TAP_LUT[b + 3] as i32;
            assert_eq!(sum, 512, "phase {} DC gain mismatch", p);
        }
        // Upscaling 1080x1920 -> 1280x2772 with 4-tap enabled
        let mut sc = YasScaleOut::default();
        assert_eq!(compute_qseed3_ex(1080.0, 1920.0, 1280.0, 2772.0, true, true, &mut sc), 0);
        assert_eq!(sc.enable_scale, 1);
        assert_eq!(sc.y_rgb_filter, FILTER_SEPARABLE);
        assert_eq!(sc.uv_filter, FILTER_BILINEAR);
        assert_eq!(sc.blend_cfg, 1);
        assert_eq!(sc.planes[0].preload_x, 6);
        assert_eq!(sc.planes[0].left_ext, 1080);
        assert_eq!(sc.planes[1].preload_x, 6);
        // Downscaling must stay bilinear even if 4-tap requested
        let mut dn = YasScaleOut::default();
        assert_eq!(compute_qseed3_ex(2560.0, 1440.0, 1280.0, 720.0, false, true, &mut dn), 0);
        assert_eq!(dn.y_rgb_filter, FILTER_BILINEAR);
        assert_eq!(dn.blend_cfg, 0);
    }

    #[test]
    fn hdr10_static_tonemap_matrix_and_monotone_curve() {
        use crate::tonemap::*;
        let mut p3 = YasHdr10TonemapOut::default();
        build_hdr10_static_tonemap(HDR10_TARGET_P3, 4000, 1000, &mut p3);
        assert_eq!(p3.valid, 1);
        // Row sums of BT.2020 -> P3 matrix must preserve D65 white (4096)
        for row in 0..3 {
            let s = p3.csc_q3_12[row * 3] + p3.csc_q3_12[row * 3 + 1] + p3.csc_q3_12[row * 3 + 2];
            assert_eq!(s, 4096);
        }
        assert_eq!(p3.tone_lut_u12[0], 0);
        assert_eq!(p3.tone_lut_u12[HDR10_CURVE_SAMPLES - 1], 4095);
        for i in 1..HDR10_CURVE_SAMPLES {
            assert!(p3.tone_lut_u12[i] >= p3.tone_lut_u12[i - 1]);
        }
        // Check PQ mid-tone (0.5 ~= 92 nits -> ~0.092 linear -> ~0.33 sRGB -> ~1350 Q12)
        assert!(p3.tone_lut_u12[32] > 900 && p3.tone_lut_u12[32] < 2200);

        let mut srgb = YasHdr10TonemapOut::default();
        build_hdr10_static_tonemap(HDR10_TARGET_SRGB, 1000, 800, &mut srgb);
        for row in 0..3 {
            let s = srgb.csc_q3_12[row * 3] + srgb.csc_q3_12[row * 3 + 1] + srgb.csc_q3_12[row * 3 + 2];
            assert_eq!(s, 4096);
        }
    }

    #[test]
    fn prop_utils_dimension_and_scaling_checks() {
        use crate::prop_utils::*;
        let cfg = YasPropUtilsConfig {
            max_upscale: 20,
            max_downscale: 4,
            disable_decimation: 1,
            disable_rotator_downscale: 1,
            ..Default::default()
        };
        init_prop_utils(&cfg);
        assert!(is_decimation_disabled());
        assert!(is_rotation_needed(90));
        assert!(!is_rotation_needed(180));
        assert!(!needs_scaling(1280, 170, 1280, 170, false, false));
        assert!(needs_scaling(1280, 720, 1280, 720, false, true));
        assert!(validate_dimensions(1280, 720, 2560, 1440, false, false));
        assert!(!validate_dimensions(1280, 720, 640, 360, false, true)); // rotator downscale disabled
    }
}
