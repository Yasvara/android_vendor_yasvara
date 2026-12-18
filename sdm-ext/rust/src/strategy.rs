//! Clean-room `#![no_std]` zero-alloc SDM Composition Strategy Engine.
//!
//! Replaces `sdm::StrategyImpl` (144 C++ methods, 120 `new`/`delete` sites) with a
//! deterministic, single-FFI-call-per-frame, fixed-buffer Rust state machine:
//!   - Fast O(N) Skip-Validate (`kErrorNone` / `kErrorNeedsLutRegen` / `kErrorNeedsValidate`)
//!   - Top-down opaque occlusion culling (`kCompositionNone`) + RC mask preservation
//!   - 4-stage composition ladder with strict Z-order integrity:
//!       0. `SDE_ONLY`    (zero GPU wakeups; smart idle-fallback suppression for <=4 layers)
//!       1. `MIXED_SMART` (single contiguous GPU band `[lo..=hi]` + priority-weighted pruning)
//!       2. `SAFE_MODE`   (minimum pipes: secure/FOD/HDR/video on SDE, rest in FBT)
//!       3. `GPU_ONLY`    (all eligible layers in FBT; guaranteed fallback)
//!   - Zero heap allocations, zero locks, zero syscalls on hot path.

use crate::abi::{
    DisplayError_kErrorNeedsLutRegen, DisplayError_kErrorNeedsValidate, DisplayError_kErrorNone,
    DisplayError_kErrorNotSupported, DisplayError_kErrorParameters, LayerBlending_kBlendingOpaque,
    LayerComposition_kCompositionCursor, LayerComposition_kCompositionGPU,
    LayerComposition_kCompositionGPUTarget, LayerComposition_kCompositionNone,
    LayerComposition_kCompositionSDE,
};
use crate::rect::YasRect;

pub const MAX_STRATEGY_LAYERS: usize = 32;
pub const MAX_ATTEMPTS: u32 = 6;

// Per-layer input flag bits (packed by thin C++ shim in 1 pass)
pub const LFLAG_SKIP: u32 = 1 << 0;
pub const LFLAG_UPDATING: u32 = 1 << 1;
pub const LFLAG_SOLID_FILL: u32 = 1 << 2;
pub const LFLAG_CURSOR: u32 = 1 << 3;
pub const LFLAG_SINGLE_BUFFER: u32 = 1 << 4;
pub const LFLAG_COLOR_TRANSFORM: u32 = 1 << 5;
pub const LFLAG_IS_GAME: u32 = 1 << 6;
pub const LFLAG_SDE_PREFERRED: u32 = 1 << 7;
pub const LFLAG_IS_DEMURA: u32 = 1 << 8;
pub const LFLAG_IS_ABC: u32 = 1 << 9;
pub const LFLAG_COMPATIBLE: u32 = 1 << 10;
pub const LFLAG_IS_NOISE: u32 = 1 << 11;
pub const LFLAG_IS_CWB: u32 = 1 << 12;
pub const LFLAG_FRONT_BUFFER: u32 = 1 << 13;
pub const LFLAG_SECURE: u32 = 1 << 14;
pub const LFLAG_HDR: u32 = 1 << 15;
pub const LFLAG_YUV: u32 = 1 << 16;
pub const LFLAG_MASK_LAYER: u32 = 1 << 17;
pub const LFLAG_RC_HANDLED: u32 = 1 << 18;
pub const LFLAG_UNSUPPORTED_PRECHECK: u32 = 1 << 19;
pub const LFLAG_FOD_PRESSED: u32 = 1 << 20;
pub const LFLAG_HAS_ALPHA_CHANNEL: u32 = 1 << 21;
pub const LFLAG_VALID_FD: u32 = 1 << 22;
pub const LFLAG_SECURE_CAMERA: u32 = 1 << 23;

// Stack-level flags
pub const SFLAG_GEOMETRY_CHANGED: u32 = 1 << 0;
pub const SFLAG_NEEDS_VALIDATE: u32 = 1 << 1;
pub const SFLAG_HDR_PRESENT: u32 = 1 << 2;
pub const SFLAG_CWB_PRESENT: u32 = 1 << 3;
pub const SFLAG_STITCH_PRESENT: u32 = 1 << 4;
pub const SFLAG_DEMURA_PRESENT: u32 = 1 << 5;
pub const SFLAG_SECURE_PRESENT: u32 = 1 << 6;
pub const SFLAG_VALIDATE_ONLY: u32 = 1 << 7;
pub const SFLAG_CLIENT_INCOMPATIBLE: u32 = 1 << 8;
pub const SFLAG_FBT_VALID: u32 = 1 << 9;
pub const SFLAG_ATTRIBUTES_CHANGED: u32 = 1 << 10;
pub const SFLAG_SKIP_PRESENT: u32 = 1 << 11;
pub const SFLAG_ANIMATING: u32 = 1 << 12;
pub const SFLAG_ADVANCE_FB_PRESENT: u32 = 1 << 13;
pub const SFLAG_SINGLE_BUF_PRESENT: u32 = 1 << 14;
pub const SFLAG_SOLID_FILL_ENABLED: u32 = 1 << 15;
pub const SFLAG_TONEMAPPER_ACTIVE: u32 = 1 << 16;
pub const SFLAG_FBT_NEEDS_VALIDATE: u32 = 1 << 17;
pub const SFLAG_FBT_CONTENT_META: u32 = 1 << 18;
pub const SFLAG_ALLOW_SKIP_VALIDATE: u32 = 1 << 19;
pub const SFLAG_CACHED_FB_READY: u32 = 1 << 20;

// Update mask bits matching `enum sdm::LayerUpdate`
pub const UMASK_SECURITY: u32 = 1 << 0;
pub const UMASK_METADATA: u32 = 1 << 1;
pub const UMASK_SURFACE_DAMAGE: u32 = 1 << 2;
pub const UMASK_SURFACE_INVALIDATE: u32 = 1 << 3;
pub const UMASK_CLIENT_COMP_REQ: u32 = 1 << 4;
pub const UMASK_COLOR_TRANSFORM: u32 = 1 << 5;
pub const UMASK_CONTENT_METADATA: u32 = 1 << 6;

// Strategy kinds for telemetry / shadow-diff diagnostics
pub const STRAT_NONE: u8 = 0;
pub const STRAT_SKIP_VALIDATE: u8 = 1;
pub const STRAT_SDE_ONLY: u8 = 2;
pub const STRAT_MIXED_SMART: u8 = 3;
pub const STRAT_SAFE_MODE: u8 = 4;
pub const STRAT_GPU_ONLY: u8 = 5;

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct YasStrategyConfig {
    pub display_id: i32,
    pub display_type: i32,
    pub mixer_w: u32,
    pub mixer_h: u32,
    pub fb_w: u32,
    pub fb_h: u32,
    pub max_blending_stages: u32,
    pub is_video_mode: u8,
    pub is_primary: u8,
    /// 0 = never GPU-fallback on idle if SDE fits; 1 = smart (only if visible > idle_min_layers); 2 = stock Qualcomm idle fallback
    pub idle_fallback_policy: u8,
    /// Minimum visible layer count before smart idle fallback activates (default 5)
    pub idle_min_layers: u8,
    pub panel_flip_h: u8,
    pub panel_flip_v: u8,
    pub _pad: [u8; 2],
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct YasLayerIn {
    pub layer_id: u64,
    pub src_rect: YasRect,
    pub dst_rect: YasRect,
    pub flags: u32,
    pub blending: i32,
    pub plane_alpha: u16,
    pub transform_bits: u16,
    pub solid_fill_color: u32,
    pub geometry_changes: u32,
    pub update_mask: u32,
    pub initial_comp: i32,
    pub frame_rate: u32,
    pub buffer_id: u64,
    pub handle_id: u64,
    pub format: u32,
    pub buf_w: u32,
    pub buf_h: u32,
    pub _pad_l: u32,
}

#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct YasStrategyFrameIn {
    pub app_layer_count: u32,
    pub gpu_target_index: i32,
    pub max_layers: u32,
    pub stack_flags: u32,
    pub fbt_sig: u64,
    pub safe_mode: u8,
    pub idle_timeout: u8,
    pub gpu_fallback_mode: u8,
    pub tonemapping_query_mandatory: u8,
    pub contention_count: u8,
    pub contention_len: u8,
    pub _pad: [u8; 2],
    pub contention_list: [u8; MAX_STRATEGY_LAYERS],
    pub layers: [YasLayerIn; MAX_STRATEGY_LAYERS],
}

impl Default for YasStrategyFrameIn {
    fn default() -> Self {
        Self {
            app_layer_count: 0,
            gpu_target_index: -1,
            max_layers: 11,
            stack_flags: 0,
            fbt_sig: 0,
            safe_mode: 0,
            idle_timeout: 0,
            gpu_fallback_mode: 0,
            tonemapping_query_mandatory: 0,
            contention_count: 0,
            contention_len: 0,
            _pad: [0; 2],
            contention_list: [0; MAX_STRATEGY_LAYERS],
            layers: [YasLayerIn::default(); MAX_STRATEGY_LAYERS],
        }
    }
}

#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct YasStrategyPlanOut {
    pub error: i32,
    pub strategy_kind: u8,
    pub has_gpu_layers: u8,
    pub hw_count: u8,
    pub fbt_hw_pos: u8,
    pub fb_crop_rect: YasRect,
    pub layer_comp: [i32; MAX_STRATEGY_LAYERS],
    /// Indices into `LayerStack::layers` (includes `gpu_target_index` when `has_gpu_layers != 0`)
    pub hw_indices: [i32; MAX_STRATEGY_LAYERS],
}

impl Default for YasStrategyPlanOut {
    fn default() -> Self {
        Self {
            error: DisplayError_kErrorNone,
            strategy_kind: STRAT_NONE,
            has_gpu_layers: 0,
            hw_count: 0,
            fbt_hw_pos: 0,
            fb_crop_rect: YasRect::ZERO,
            layer_comp: [LayerComposition_kCompositionGPU; MAX_STRATEGY_LAYERS],
            hw_indices: [-1; MAX_STRATEGY_LAYERS],
        }
    }
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct YasStrategyStats {
    pub frames_total: u64,
    pub skip_validate_hits: u64,
    pub sde_only_frames: u64,
    pub mixed_frames: u64,
    pub safe_mode_frames: u64,
    pub gpu_only_frames: u64,
    pub idle_suppressed: u64,
    pub occluded_layers_culled: u64,
    pub retry_attempts: u64,
    pub cached_fbt_hits: u64,
}

#[derive(Copy, Clone, Debug)]
struct PrevLayerSnap {
    layer_id: u64,
    buffer_id: u64,
    handle_id: u64,
    format: u32,
    buf_w: u32,
    buf_h: u32,
    flags: u32,
    plan_comp: i32,
    blending: i32,
    plane_alpha: u16,
    transform_bits: u16,
    solid_fill_color: u32,
    src_rect: YasRect,
    dst_rect: YasRect,
}

impl Default for PrevLayerSnap {
    fn default() -> Self {
        Self {
            layer_id: 0,
            buffer_id: 0,
            handle_id: 0,
            format: 0,
            buf_w: 0,
            buf_h: 0,
            flags: 0,
            plan_comp: LayerComposition_kCompositionGPU,
            blending: 0,
            plane_alpha: 0xffff,
            transform_bits: 0,
            solid_fill_color: 0,
            src_rect: YasRect::ZERO,
            dst_rect: YasRect::ZERO,
        }
    }
}

#[derive(Copy, Clone, Debug)]
pub struct YasStrategyEngine {
    pub cfg: YasStrategyConfig,
    pub disable_gpu_comp: bool,
    pub idle_active_ms: u32,
    pub idle_inactive_ms: u32,

    // Per-cycle state (reset on Start)
    attempt: u32,
    validated_once: bool,
    last_had_gpu: bool,
    last_cached_fbt: bool,
    last_was_idle_gpu: bool,
    prev_fbt_sig: u64,
    prev_stack_flags: u32,
    prev_app_count: u32,
    prev_layers: [PrevLayerSnap; MAX_STRATEGY_LAYERS],
    /// Cumulative unsupported bitmask across retry attempts within one Prepare() cycle
    cycle_forced_gpu: u32,
    /// Extra layers promoted to GPU from `contention_list` on retry attempts
    cycle_extra_gpu_budget: u8,
    last_plan: YasStrategyPlanOut,

    pub stats: YasStrategyStats,
}

impl YasStrategyEngine {
    pub fn new(cfg: YasStrategyConfig) -> Self {
        Self {
            cfg,
            disable_gpu_comp: false,
            idle_active_ms: 0,
            idle_inactive_ms: 0,
            attempt: 0,
            validated_once: false,
            last_had_gpu: false,
            last_cached_fbt: false,
            last_was_idle_gpu: false,
            prev_fbt_sig: 0,
            prev_stack_flags: 0,
            prev_app_count: 0,
            prev_layers: [PrevLayerSnap::default(); MAX_STRATEGY_LAYERS],
            cycle_forced_gpu: 0,
            cycle_extra_gpu_budget: 0,
            last_plan: YasStrategyPlanOut::default(),
            stats: YasStrategyStats::default(),
        }
    }

    pub fn reconfigure(&mut self, cfg: YasStrategyConfig) {
        self.cfg = cfg;
        self.purge();
    }

    pub fn purge(&mut self) {
        self.validated_once = false;
        self.last_had_gpu = false;
        self.last_cached_fbt = false;
        self.prev_fbt_sig = 0;
        self.prev_stack_flags = 0;
        self.prev_app_count = 0;
        self.attempt = 0;
        self.cycle_forced_gpu = 0;
        self.cycle_extra_gpu_budget = 0;
    }

    pub fn reset_strategy(&mut self) -> u32 {
        self.attempt = 0;
        self.cycle_forced_gpu = 0;
        self.cycle_extra_gpu_budget = 0;
        MAX_ATTEMPTS
    }

    pub fn set_composition_state(&mut self, comp_type: i32, enable: bool) -> i32 {
        if comp_type == LayerComposition_kCompositionGPU {
            self.disable_gpu_comp = !enable;
            DisplayError_kErrorNone
        } else {
            DisplayError_kErrorNotSupported
        }
    }

    pub fn set_idle_timeout_ms(&mut self, active_ms: u32, inactive_ms: u32) {
        self.idle_active_ms = active_ms;
        self.idle_inactive_ms = inactive_ms;
    }

    /// Mirrors `StrategyInterface::Start()`: returns `kErrorNone` (skip-validate),
    /// `kErrorNeedsLutRegen`, `kErrorNeedsValidate`, or `kErrorNotSupported` if stack > 32.
    pub fn start(&mut self, frame: &YasStrategyFrameIn, max_attempts_out: &mut u32) -> i32 {
        self.stats.frames_total = self.stats.frames_total.saturating_add(1);
        *max_attempts_out = MAX_ATTEMPTS;

        if frame.app_layer_count as usize > MAX_STRATEGY_LAYERS {
            self.purge();
            return DisplayError_kErrorNotSupported;
        }

        // Fast skip-validate check matching `StrategyImpl::CanSkipValidate`
        let skip_res = self.can_skip_validate(frame);
        if skip_res == 2 {
            self.stats.skip_validate_hits = self.stats.skip_validate_hits.saturating_add(1);
            return DisplayError_kErrorNone;
        }
        if skip_res == 1 {
            self.stats.skip_validate_hits = self.stats.skip_validate_hits.saturating_add(1);
            return DisplayError_kErrorNeedsLutRegen;
        }

        self.attempt = 0;
        self.cycle_forced_gpu = 0;
        self.cycle_extra_gpu_budget = 0;
        DisplayError_kErrorNeedsValidate
    }

    /// Returns 0 = full validate needed, 1 = LUT-only cycle, 2 = skip validate completely.
    /// Mirrors `StrategyImpl::CanSkipValidate` + `CacheManager::IsLayerFlagUpdated` (Ghidra-verified).
    fn can_skip_validate(&self, frame: &YasStrategyFrameIn) -> u8 {
        if !self.validated_once {
            return 0;
        }
        if (frame.stack_flags & SFLAG_ALLOW_SKIP_VALIDATE) == 0 {
            return 0;
        }
        if (frame.stack_flags
            & (SFLAG_GEOMETRY_CHANGED
                | SFLAG_ATTRIBUTES_CHANGED
                | SFLAG_NEEDS_VALIDATE
                | SFLAG_CWB_PRESENT
                | SFLAG_VALIDATE_ONLY
                | SFLAG_CLIENT_INCOMPATIBLE
                | SFLAG_SINGLE_BUF_PRESENT
                | SFLAG_SOLID_FILL_ENABLED
                | SFLAG_TONEMAPPER_ACTIVE
                | SFLAG_FBT_NEEDS_VALIDATE))
            != 0
        {
            return 0;
        }
        // Mirrors CacheManager::IsLayerFlagUpdated: advance_fb_present toggle invalidates skip-validate
        if ((frame.stack_flags ^ self.prev_stack_flags) & SFLAG_ADVANCE_FB_PRESENT) != 0 {
            return 0;
        }
        // If previous frame rendered a fresh GPU_TARGET (not yet flipped to cached-FBT),
        // run one validate cycle so Stop() can promote static GPU layers to cached-FBT (0% GPU).
        if self.last_had_gpu && !self.last_cached_fbt {
            return 0;
        }
        if self.last_had_gpu
            && ((frame.stack_flags & SFLAG_FBT_VALID) == 0
                || frame.fbt_sig == 0
                || frame.fbt_sig != self.prev_fbt_sig)
        {
            return 0;
        }
        if frame.gpu_fallback_mode != 0 || frame.safe_mode != 0 {
            return 0;
        }
        if frame.idle_timeout != 0 && self.should_idle_fallback(frame) {
            return 0;
        }
        if self.last_was_idle_gpu && frame.idle_timeout == 0 {
            // Exiting idle GPU fallback requires re-promotion back to SDE
            return 0;
        }
        if frame.app_layer_count != self.prev_app_count {
            return 0;
        }

        let n = frame.app_layer_count as usize;
        let skip_present = (frame.stack_flags & SFLAG_SKIP_PRESENT) != 0;
        let mut content_meta_only = (frame.stack_flags & SFLAG_FBT_CONTENT_META) != 0;
        let mut i = 0usize;
        while i < n {
            let l = &frame.layers[i];
            let p = &self.prev_layers[i];
            if l.layer_id != p.layer_id {
                return 0;
            }
            if (l.flags & LFLAG_SINGLE_BUFFER) != 0 {
                return 0;
            }
            if l.geometry_changes != 0 {
                return 0;
            }
            // Never skip-validate if any non-solid-fill, non-RC layer lacks a valid buffer fd
            if (l.flags & (LFLAG_VALID_FD | LFLAG_SOLID_FILL | LFLAG_RC_HANDLED)) == 0 {
                return 0;
            }
            // Any structural or compatible flag change invalidates skip-validate (IsLayerFlagUpdated)
            let structural_mask = LFLAG_SKIP | LFLAG_SOLID_FILL | LFLAG_CURSOR | LFLAG_SECURE
                | LFLAG_HDR | LFLAG_RC_HANDLED | LFLAG_UNSUPPORTED_PRECHECK | LFLAG_COLOR_TRANSFORM
                | LFLAG_COMPATIBLE | LFLAG_FRONT_BUFFER | LFLAG_SINGLE_BUFFER | LFLAG_SECURE_CAMERA;
            if (l.flags & structural_mask) != (p.flags & structural_mask) {
                return 0;
            }
            // Mirrors StrategyImpl::CanSkipValidate:17538-17555
            if l.initial_comp == LayerComposition_kCompositionGPU
                && !skip_present
                && (l.flags & LFLAG_UPDATING) == 0
            {
                return 0;
            }
            // CommitLayerParams only copies fd/stride/offset/size/handle_id on SkipValidate —
            // any change in geometry, blending, alpha, transform, format, or buffer dimensions
            // MUST force full validate for both SDE and GPU layers!
            if !l.dst_rect.is_congruent(p.dst_rect)
                || !l.src_rect.is_congruent(p.src_rect)
                || l.plane_alpha != p.plane_alpha
                || l.blending != p.blending
                || l.transform_bits != p.transform_bits
                || l.solid_fill_color != p.solid_fill_color
                || l.format != p.format
                || l.buf_w != p.buf_w
                || l.buf_h != p.buf_h
            {
                return 0;
            }
            let um = l.update_mask & 0x7f;
            if um != 0 {
                if um == UMASK_CONTENT_METADATA {
                    content_meta_only = true;
                } else if self.cfg.is_video_mode != 0
                    && um == UMASK_SURFACE_DAMAGE
                    && p.plan_comp != LayerComposition_kCompositionGPU
                {
                    // Video mode ignores pure surface damage for SDE layers on skip-validate
                } else if um == UMASK_CLIENT_COMP_REQ
                    && p.plan_comp == LayerComposition_kCompositionGPU
                    && (l.flags & LFLAG_UPDATING) == 0
                    && l.buffer_id == p.buffer_id
                    && l.handle_id == p.handle_id
                {
                    // Static GPU layer (e.g. ScreenDecorHwcOverlay A8 mask) keeps CLIENT_COMP_REQ set
                    // while buffer & geometry remain unchanged.
                } else {
                    return 0;
                }
            }
            // If previously GPU composed (cached FBT), require static identical buffer & zero real updates
            if p.plan_comp == LayerComposition_kCompositionGPU {
                if (l.flags & (LFLAG_UPDATING | LFLAG_FRONT_BUFFER | LFLAG_SKIP)) != 0 {
                    return 0;
                }
                let gpu_um = um & !UMASK_CLIENT_COMP_REQ;
                if gpu_um != 0 || l.buffer_id != p.buffer_id || l.handle_id != p.handle_id {
                    return 0;
                }
            }
            if p.plan_comp == LayerComposition_kCompositionNone && (l.flags & LFLAG_RC_HANDLED) == 0 {
                return 0;
            }
            i += 1;
        }

        if content_meta_only || frame.tonemapping_query_mandatory != 0 {
            1
        } else {
            2
        }
    }

    #[inline]
    fn should_idle_fallback(&self, frame: &YasStrategyFrameIn) -> bool {
        if frame.idle_timeout == 0 || self.disable_gpu_comp || frame.gpu_target_index < 0 {
            return false;
        }
        match self.cfg.idle_fallback_policy {
            0 => false, // Always keep SDE pipes when feasible (zero idle CLIENT spikes)
            1 => {
                // Count non-RC app layers so ScreenDecorHwcOverlay doesn't inflate count
                let n = (frame.app_layer_count as usize).min(MAX_STRATEGY_LAYERS);
                let mut non_rc = 0u32;
                let mut i = 0usize;
                while i < n {
                    let f = frame.layers[i].flags;
                    if (f & (LFLAG_MASK_LAYER | LFLAG_RC_HANDLED)) != (LFLAG_MASK_LAYER | LFLAG_RC_HANDLED) {
                        non_rc += 1;
                    }
                    i += 1;
                }
                let thresh = if self.cfg.idle_min_layers == 0 { 6 } else { self.cfg.idle_min_layers as u32 };
                non_rc >= thresh
            }
            _ => frame.app_layer_count > 1, // Stock Qualcomm policy
        }
    }

    /// Computes next composition plan for `CompManager::Prepare()` retry loop.
    pub fn next_strategy(&mut self, frame: &YasStrategyFrameIn) -> YasStrategyPlanOut {
        let mut out = YasStrategyPlanOut::default();
        let n = frame.app_layer_count as usize;
        if n > MAX_STRATEGY_LAYERS {
            out.error = DisplayError_kErrorNotSupported;
            return out;
        }
        if n == 0 {
            out.error = DisplayError_kErrorNone;
            out.strategy_kind = STRAT_SDE_ONLY;
            self.last_plan = out;
            return out;
        }

        let cur_attempt = self.attempt;
        if cur_attempt >= MAX_ATTEMPTS {
            out.error = DisplayError_kErrorNotSupported;
            return out;
        }
        if cur_attempt > 0 {
            self.stats.retry_attempts = self.stats.retry_attempts.saturating_add(1);
        }
        self.attempt += 1;

        // Absorb newly reported precheck / resource-prepare unsupported bits
        let mut i = 0usize;
        while i < n {
            if (frame.layers[i].flags & (LFLAG_SKIP | LFLAG_UNSUPPORTED_PRECHECK)) != 0 {
                self.cycle_forced_gpu |= 1u32 << i;
            }
            i += 1;
        }
        if cur_attempt > 0 && frame.contention_count > 0 {
            self.cycle_extra_gpu_budget =
                self.cycle_extra_gpu_budget.saturating_add(frame.contention_count);
        }

        // Compute visibility & opaque occlusion culling (top-down)
        let mut visible = [true; MAX_STRATEGY_LAYERS];
        let mut rc_mask = [false; MAX_STRATEGY_LAYERS];
        self.compute_visibility(frame, n, &mut visible, &mut rc_mask);

        let can_gpu = !self.disable_gpu_comp && frame.gpu_target_index >= 0;
        let max_hw = (frame.max_layers as usize).clamp(1, MAX_STRATEGY_LAYERS);

        // Hard GPU fallback requested by CompManager (e.g. DoGpuFallback)
        if frame.gpu_fallback_mode != 0 && can_gpu {
            return self.build_gpu_only(frame, n, &visible, &rc_mask, STRAT_GPU_ONLY);
        }

        // Idle timeout policy check
        if frame.idle_timeout != 0 {
            if self.should_idle_fallback(frame) && cur_attempt == 0 {
                self.last_was_idle_gpu = true;
                return self.build_gpu_only(frame, n, &visible, &rc_mask, STRAT_GPU_ONLY);
            } else if cur_attempt == 0 {
                self.stats.idle_suppressed = self.stats.idle_suppressed.saturating_add(1);
            }
        }
        self.last_was_idle_gpu = false;

        // Determine forced GPU bitmask for visible non-RC layers
        let mut forced_gpu = 0u32;
        let mut visible_count = 0usize;
        i = 0;
        while i < n {
            if visible[i] && !rc_mask[i] {
                visible_count += 1;
                if (self.cycle_forced_gpu & (1u32 << i)) != 0 {
                    forced_gpu |= 1u32 << i;
                }
            }
            i += 1;
        }

        // CompManager::PrepareStrategyConstraints forces `safe_mode = true` whenever
        // `idle_fallback` is set or after a kernel Validate() failure; honor safe_mode
        // immediately on retry instead of burning 2 extra mixed attempts.
        let effective_safe = frame.safe_mode != 0 && frame.idle_timeout == 0;
        if effective_safe && can_gpu {
            return match cur_attempt {
                0 | 1 => self.build_safe_mode(frame, n, &visible, &rc_mask, max_hw),
                _ => self.build_gpu_only(frame, n, &visible, &rc_mask, STRAT_GPU_ONLY),
            };
        }

        // Stage dispatch ladder based on attempt number and constraints
        match cur_attempt {
            // Attempt 0: Try pure SDE if no forced GPU, not safe_mode, and fits in max_hw
            0 if forced_gpu == 0 && !effective_safe && visible_count <= max_hw => {
                self.build_sde_only(frame, n, &visible, &rc_mask)
            }
            // Attempt 0 (when forced_gpu != 0 or > max_hw) or Attempt 1..=2: Smart Mixed Mode
            0 | 1 | 2 => {
                if !can_gpu {
                    if visible_count <= max_hw && forced_gpu == 0 {
                        self.build_sde_only(frame, n, &visible, &rc_mask)
                    } else {
                        out.error = DisplayError_kErrorNotSupported;
                        out
                    }
                } else {
                    let extra = if cur_attempt == 0 {
                        0
                    } else if frame.contention_count > 0 {
                        self.cycle_extra_gpu_budget as usize
                    } else {
                        cur_attempt as usize
                    };
                    self.build_mixed_smart(frame, n, &visible, &rc_mask, forced_gpu, max_hw, extra)
                }
            }
            // Attempt 3: Safe Mode (secure / FOD / HDR / single active video on SDE, rest GPU)
            3 if can_gpu => self.build_safe_mode(frame, n, &visible, &rc_mask, max_hw),
            // Attempt 4..: Guaranteed GPU-only fallback
            _ if can_gpu => self.build_gpu_only(frame, n, &visible, &rc_mask, STRAT_GPU_ONLY),
            _ => {
                out.error = DisplayError_kErrorNotSupported;
                out
            }
        }
    }

    /// Mirrors `StrategyImpl::NeedsFrameBufferRefresh()` (Ghidra-verified): returns `0` when the
    /// previous committed `GPU_TARGET` in `DisplayBase::cached_framebuffer_` already holds the exact
    /// static GPU layers for this frame, so SF can skip RenderEngine GPU composition (`0%` GPU).
    fn needs_fb_refresh_reason(&self, frame: &YasStrategyFrameIn) -> u8 {
        if !self.validated_once {
            return 1;
        }
        if !self.last_had_gpu || self.last_plan.has_gpu_layers == 0 || frame.gpu_target_index < 0 {
            return 2;
        }
        if (frame.stack_flags & SFLAG_CACHED_FB_READY) == 0 {
            return 13;
        }
        if (frame.stack_flags & SFLAG_FBT_VALID) == 0
            || frame.fbt_sig == 0
            || frame.fbt_sig != self.prev_fbt_sig
        {
            return 3;
        }
        if (frame.stack_flags
            & (SFLAG_CWB_PRESENT
                | SFLAG_CLIENT_INCOMPATIBLE
                | SFLAG_GEOMETRY_CHANGED
                | SFLAG_ATTRIBUTES_CHANGED
                | SFLAG_SKIP_PRESENT
                | SFLAG_FBT_NEEDS_VALIDATE))
            != 0
        {
            return 4;
        }
        // Mirrors StrategyImpl::NeedsFrameBufferRefresh:10084-10090 (animating flag transition)
        if ((frame.stack_flags | self.prev_stack_flags) & SFLAG_ANIMATING) != 0 {
            return 14;
        }
        let n = (frame.app_layer_count as usize).min(MAX_STRATEGY_LAYERS);
        if n as u32 != self.prev_app_count {
            return 5;
        }
        let mut i = 0usize;
        while i < n {
            let l = &frame.layers[i];
            let p = &self.prev_layers[i];
            if (l.flags & LFLAG_SKIP) != 0 {
                return 6;
            }
            // Mirrors StrategyImpl::NeedsFrameBufferRefresh this[0x3241] (unsupported non-mask layer).
            // Allow static A8 decoration masks (kFormatA8 == 29) even when mask_layer == 0.
            const FORMAT_A8: u32 = 29;
            if (l.flags & LFLAG_UNSUPPORTED_PRECHECK) != 0
                && (l.flags & LFLAG_MASK_LAYER) == 0
                && l.format != FORMAT_A8
            {
                return 15;
            }
            if l.layer_id != p.layer_id {
                return 7;
            }
            let cur_comp = self.last_plan.layer_comp[i];
            if cur_comp != p.plan_comp {
                return 8;
            }
            if cur_comp == LayerComposition_kCompositionGPU {
                if (l.flags
                    & (LFLAG_UPDATING
                        | LFLAG_SINGLE_BUFFER
                        | LFLAG_FRONT_BUFFER
                        | LFLAG_SECURE))
                    != 0
                {
                    return 9;
                }
                // Mirrors StrategyImpl::NeedsFrameBufferRefresh (Ghidra 0x1d0558):
                // UMASK_CLIENT_COMP_REQ (0x10) is set every frame on static A8/DISPLAY_DECORATION
                // masks and must NOT invalidate cached FBT when updating==0 and buffer/geometry match.
                if (l.update_mask & 0x7f & !UMASK_CLIENT_COMP_REQ) != 0 {
                    return 10;
                }
                if l.buffer_id != p.buffer_id
                    || l.handle_id != p.handle_id
                    || l.format != p.format
                    || l.buf_w != p.buf_w
                    || l.buf_h != p.buf_h
                {
                    return 16;
                }
                const STRUCTURAL_GPU_FLAGS: u32 = LFLAG_SOLID_FILL
                    | LFLAG_COLOR_TRANSFORM
                    | LFLAG_HDR
                    | LFLAG_YUV
                    | LFLAG_MASK_LAYER
                    | LFLAG_RC_HANDLED;
                if (l.flags & STRUCTURAL_GPU_FLAGS) != (p.flags & STRUCTURAL_GPU_FLAGS) {
                    return 17;
                }
                if !l.dst_rect.is_congruent(p.dst_rect)
                    || !l.src_rect.is_congruent(p.src_rect)
                    || l.plane_alpha != p.plane_alpha
                    || l.blending != p.blending
                    || l.transform_bits != p.transform_bits
                    || l.solid_fill_color != p.solid_fill_color
                {
                    return 11;
                }
            }
            i += 1;
        }
        0
    }

    pub fn stop(&mut self, frame: &YasStrategyFrameIn, cached_fbt_out: &mut u8) -> i32 {
        if (frame.stack_flags & SFLAG_VALIDATE_ONLY) != 0 {
            *cached_fbt_out = 12u8 << 1;
            return DisplayError_kErrorNone;
        }
        let reason = if self.last_plan.has_gpu_layers != 0 {
            self.needs_fb_refresh_reason(frame)
        } else {
            255
        };
        let cached_fbt = reason == 0;
        // Pack: bit 0 = cached_fbt (1 = cached, 0 = refresh); bits [7:1] = diagnostic reason
        *cached_fbt_out = if cached_fbt { 1 } else { reason << 1 };
        if cached_fbt {
            self.stats.cached_fbt_hits = self.stats.cached_fbt_hits.saturating_add(1);
        }

        let n = (frame.app_layer_count as usize).min(MAX_STRATEGY_LAYERS);
        self.prev_app_count = n as u32;
        self.prev_fbt_sig = frame.fbt_sig;
        self.prev_stack_flags = frame.stack_flags;
        let mut i = 0usize;
        while i < n {
            let l = &frame.layers[i];
            self.prev_layers[i] = PrevLayerSnap {
                layer_id: l.layer_id,
                buffer_id: l.buffer_id,
                handle_id: l.handle_id,
                format: l.format,
                buf_w: l.buf_w,
                buf_h: l.buf_h,
                flags: l.flags,
                plan_comp: self.last_plan.layer_comp[i],
                blending: l.blending,
                plane_alpha: l.plane_alpha,
                transform_bits: l.transform_bits,
                solid_fill_color: l.solid_fill_color,
                src_rect: l.src_rect,
                dst_rect: l.dst_rect,
            };
            i += 1;
        }
        self.validated_once = true;
        self.last_had_gpu = self.last_plan.has_gpu_layers != 0;
        self.last_cached_fbt = cached_fbt;
        match self.last_plan.strategy_kind {
            STRAT_SDE_ONLY => self.stats.sde_only_frames += 1,
            STRAT_MIXED_SMART => self.stats.mixed_frames += 1,
            STRAT_SAFE_MODE => self.stats.safe_mode_frames += 1,
            STRAT_GPU_ONLY => self.stats.gpu_only_frames += 1,
            _ => {}
        }
        DisplayError_kErrorNone
    }

    fn compute_visibility(
        &mut self,
        frame: &YasStrategyFrameIn,
        n: usize,
        visible: &mut [bool; MAX_STRATEGY_LAYERS],
        rc_mask: &mut [bool; MAX_STRATEGY_LAYERS],
    ) {
        let mw = if self.cfg.mixer_w > 0 { self.cfg.mixer_w } else { 1280 } as f32;
        let mh = if self.cfg.mixer_h > 0 { self.cfg.mixer_h } else { 2772 } as f32;
        let mut remaining = YasRect::new(0.0, 0.0, mw, mh);

        let mut i = n;
        while i > 0 {
            i -= 1;
            let l = &frame.layers[i];
            // Rounded corner / display decoration mask handled by RC HW
            if (l.flags & LFLAG_RC_HANDLED) != 0 {
                rc_mask[i] = true;
                visible[i] = false;
                continue;
            }
            if !l.dst_rect.is_valid() {
                visible[i] = false;
                self.stats.occluded_layers_culled += 1;
                continue;
            }
            // Fully transparent layer (e.g. SurfaceFlinger Planner CachedSet-covered
            // layers with alpha=0 and full-screen override displayFrame) contributes
            // zero pixels — cull before pipe allocation so invisible 16x-upscaled
            // overlays never exhaust VIG scaler pipes and force MIXED/GPU fallback.
            if l.plane_alpha == 0
                && (l.flags & (LFLAG_SECURE | LFLAG_FOD_PRESSED | LFLAG_SKIP | LFLAG_MASK_LAYER)) == 0
            {
                visible[i] = false;
                self.stats.occluded_layers_culled += 1;
                continue;
            }
            // Transparent solid fill at bottom (no layers below) is invisible
            if (l.flags & LFLAG_SOLID_FILL) != 0 && (l.solid_fill_color & 0x00ff_ffff) == 0 && i == 0 {
                // Keep bottom black solid fill if it's the only layer so display still has 1 HW layer
                if n > 1 {
                    visible[i] = false;
                    self.stats.occluded_layers_culled += 1;
                    continue;
                }
            }
            let inter = remaining.intersect(l.dst_rect);
            if !inter.is_valid() {
                // Completely occluded by opaque layer(s) above
                // Never cull secure/FOD/skip layers defensively
                if (l.flags & (LFLAG_SECURE | LFLAG_FOD_PRESSED | LFLAG_SKIP)) == 0 {
                    visible[i] = false;
                    self.stats.occluded_layers_culled += 1;
                    continue;
                }
            }
            // Opaque full-alpha layer trims remaining visible screen region for layers beneath
            if l.blending == LayerBlending_kBlendingOpaque
                && l.plane_alpha == 0xffff
                && ((l.flags & LFLAG_SOLID_FILL) != 0 || l.src_rect.is_valid())
            {
                remaining = remaining.subtract(inter);
            }
        }
    }

    fn build_sde_only(
        &mut self,
        frame: &YasStrategyFrameIn,
        n: usize,
        visible: &[bool; MAX_STRATEGY_LAYERS],
        rc_mask: &[bool; MAX_STRATEGY_LAYERS],
    ) -> YasStrategyPlanOut {
        let mut out = YasStrategyPlanOut::default();
        out.strategy_kind = STRAT_SDE_ONLY;
        out.has_gpu_layers = 0;

        let mut hw = 0usize;
        let mut i = 0usize;
        while i < n {
            if rc_mask[i] {
                // RC HW renders this mask layer directly; SDMLayer::SetComposition maps
                // (kCompositionSDE + mask_layer) -> COMP_DISPLAY_DECORATION (6/6), while
                // omitting it from hw_indices keeps it off SSPP pipes.
                out.layer_comp[i] = LayerComposition_kCompositionSDE;
            } else if !visible[i] {
                out.layer_comp[i] = LayerComposition_kCompositionNone;
            } else {
                let comp = if (frame.layers[i].flags & LFLAG_CURSOR) != 0 {
                    LayerComposition_kCompositionCursor
                } else {
                    LayerComposition_kCompositionSDE
                };
                out.layer_comp[i] = comp;
                out.hw_indices[hw] = i as i32;
                hw += 1;
            }
            i += 1;
        }
        // DPU requires at least 1 HW layer; if everything got culled, keep top non-RC layer
        if hw == 0 {
            let mut k = n;
            while k > 0 {
                k -= 1;
                if !rc_mask[k] {
                    out.layer_comp[k] = LayerComposition_kCompositionSDE;
                    out.hw_indices[0] = k as i32;
                    hw = 1;
                    break;
                }
            }
        }
        out.hw_count = hw as u8;
        out.error = DisplayError_kErrorNone;
        self.last_plan = out;
        out
    }

    /// Priority score for keeping a layer on SDE (higher = keep on SDE longer).
    #[inline]
    fn sde_priority(l: &YasLayerIn) -> u32 {
        let mut p = 10u32;
        if (l.flags & LFLAG_SECURE) != 0 { p += 1000; }
        if (l.flags & (LFLAG_FOD_PRESSED | LFLAG_SDE_PREFERRED)) != 0 { p += 500; }
        if (l.flags & LFLAG_HDR) != 0 { p += 200; }
        if (l.flags & LFLAG_YUV) != 0 { p += 150; }
        if (l.flags & LFLAG_IS_GAME) != 0 { p += 120; }
        if (l.flags & LFLAG_UPDATING) != 0 { p += 60; }
        if (l.flags & LFLAG_CURSOR) != 0 { p += 40; }
        if (l.flags & LFLAG_SOLID_FILL) != 0 { p += 5; }
        p
    }

    fn build_mixed_smart(
        &mut self,
        frame: &YasStrategyFrameIn,
        n: usize,
        visible: &[bool; MAX_STRATEGY_LAYERS],
        rc_mask: &[bool; MAX_STRATEGY_LAYERS],
        forced_gpu: u32,
        max_hw: usize,
        extra_demote: usize,
    ) -> YasStrategyPlanOut {
        let mut gpu_mask = forced_gpu;

        // Incorporate top contending layers from ResourceImpl/Precheck feedback
        if extra_demote > 0 {
            let clen = (frame.contention_len as usize).min(MAX_STRATEGY_LAYERS);
            let mut demoted = 0usize;
            let mut k = 0usize;
            while k < clen && demoted < extra_demote {
                let idx = frame.contention_list[k] as usize;
                if idx < n
                    && visible[idx]
                    && !rc_mask[idx]
                    && (frame.layers[idx].flags & LFLAG_SECURE) == 0
                    && (gpu_mask & (1u32 << idx)) == 0
                {
                    gpu_mask |= 1u32 << idx;
                    demoted += 1;
                }
                k += 1;
            }
            // If contention_list was empty (retry without contention list), expand existing GPU band
            // into its lowest-priority neighbor first (avoid jumping across active layers to index 0).
            while demoted < extra_demote {
                if let Some((b_lo, b_hi)) = Self::band_bounds(n, gpu_mask) {
                    let cand_lo = Self::find_prev_sde(b_lo, visible, rc_mask, gpu_mask, frame);
                    let cand_hi = Self::find_next_sde(b_hi, n, visible, rc_mask, gpu_mask, frame);
                    let pick = match (cand_lo, cand_hi) {
                        (Some(a), Some(b)) => {
                            if Self::sde_priority(&frame.layers[a]) <= Self::sde_priority(&frame.layers[b]) {
                                Some(a)
                            } else {
                                Some(b)
                            }
                        }
                        (Some(a), None) => Some(a),
                        (None, Some(b)) => Some(b),
                        (None, None) => None,
                    };
                    if let Some(victim) = pick {
                        gpu_mask |= 1u32 << victim;
                        demoted += 1;
                        continue;
                    }
                }
                if let Some(victim) = self.pick_demote_victim(frame, n, visible, rc_mask, gpu_mask) {
                    gpu_mask |= 1u32 << victim;
                    demoted += 1;
                } else {
                    break;
                }
            }
        }

        // Expand GPU band to a single contiguous Z-range `[lo..=hi]` for 100% Z-order correctness
        // with the single GPU_TARGET framebuffer, unless a secure layer sits inside `[lo..=hi]`.
        let (mut lo, mut hi) = match Self::band_bounds(n, gpu_mask) {
            Some(b) => b,
            None => {
                // No forced GPU layers, just too many visible layers for `max_hw`: seed band at lowest-priority layer
                match self.pick_demote_victim(frame, n, visible, rc_mask, 0) {
                    Some(v) => {
                        gpu_mask |= 1u32 << v;
                        (v, v)
                    }
                    None => return self.build_gpu_only(frame, n, visible, rc_mask, STRAT_GPU_ONLY),
                }
            }
        };

        // Mark everything inside [lo..=hi] as GPU (skipping RC masks; never putting secure into GPU)
        let mut idx = lo;
        while idx <= hi {
            if visible[idx] && !rc_mask[idx] && (frame.layers[idx].flags & LFLAG_SECURE) == 0 {
                gpu_mask |= 1u32 << idx;
            }
            idx += 1;
        }

        // Only absorb contiguous static layers into GPU_TARGET when HW pipe count exceeds
        // `max_hw`. When sufficient DPU pipes are available (e.g. only a top overlay forced
        // CLIENT), keep static overlays like StatusBar / Pentas on dedicated SDE pipes.
        let mut hw_needed = Self::count_hw_for_band(n, visible, rc_mask, gpu_mask);
        if hw_needed > max_hw
            && (frame.stack_flags & (SFLAG_SKIP_PRESENT | SFLAG_ANIMATING)) == 0
        {
            let static_block_flags = LFLAG_UPDATING
                | LFLAG_SINGLE_BUFFER
                | LFLAG_FRONT_BUFFER
                | LFLAG_SECURE
                | LFLAG_HDR
                | LFLAG_YUV
                | LFLAG_SDE_PREFERRED
                | LFLAG_FOD_PRESSED
                | LFLAG_CURSOR
                | LFLAG_IS_GAME;
            while hw_needed > max_hw {
                let Some(prev) = Self::find_prev_sde(lo, visible, rc_mask, gpu_mask, frame) else {
                    break;
                };
                if (frame.layers[prev].flags & static_block_flags) == 0 {
                    lo = prev;
                    gpu_mask |= 1u32 << prev;
                    hw_needed = Self::count_hw_for_band(n, visible, rc_mask, gpu_mask);
                } else {
                    break;
                }
            }
            while hw_needed > max_hw {
                let Some(next) = Self::find_next_sde(hi, n, visible, rc_mask, gpu_mask, frame) else {
                    break;
                };
                if (frame.layers[next].flags & static_block_flags) == 0 {
                    hi = next;
                    gpu_mask |= 1u32 << next;
                    hw_needed = Self::count_hw_for_band(n, visible, rc_mask, gpu_mask);
                } else {
                    break;
                }
            }
        }

        // If HW layer count still exceeds `max_hw`, expand `[lo..=hi]` toward lower-priority neighbor
        loop {
            let hw_needed = Self::count_hw_for_band(n, visible, rc_mask, gpu_mask);
            if hw_needed <= max_hw {
                break;
            }
            // Compare candidate immediately below `lo` vs immediately above `hi`
            let cand_lo = Self::find_prev_sde(lo, visible, rc_mask, gpu_mask, frame);
            let cand_hi = Self::find_next_sde(hi, n, visible, rc_mask, gpu_mask, frame);
            match (cand_lo, cand_hi) {
                (Some(a), Some(b)) => {
                    if Self::sde_priority(&frame.layers[a]) <= Self::sde_priority(&frame.layers[b]) {
                        lo = a;
                        gpu_mask |= 1u32 << a;
                    } else {
                        hi = b;
                        gpu_mask |= 1u32 << b;
                    }
                }
                (Some(a), None) => {
                    lo = a;
                    gpu_mask |= 1u32 << a;
                }
                (None, Some(b)) => {
                    hi = b;
                    gpu_mask |= 1u32 << b;
                }
                (None, None) => {
                    return self.build_gpu_only(frame, n, visible, rc_mask, STRAT_GPU_ONLY);
                }
            }
        }

        self.emit_mixed_plan(frame, n, visible, rc_mask, gpu_mask, STRAT_MIXED_SMART)
    }

    fn build_safe_mode(
        &mut self,
        frame: &YasStrategyFrameIn,
        n: usize,
        visible: &[bool; MAX_STRATEGY_LAYERS],
        rc_mask: &[bool; MAX_STRATEGY_LAYERS],
        max_hw: usize,
    ) -> YasStrategyPlanOut {
        // Keep only secure, FOD/sde_preferred, or top HDR/YUV video layer on SDE; rest GPU.
        let mut gpu_mask = 0u32;
        let mut sde_kept = 0usize;
        let mut i = 0usize;
        while i < n {
            if visible[i] && !rc_mask[i] {
                let f = frame.layers[i].flags;
                let keep_sde = (f & LFLAG_SECURE) != 0
                    || ((f & (LFLAG_FOD_PRESSED | LFLAG_SDE_PREFERRED)) != 0 && sde_kept + 1 < max_hw)
                    || ((f & (LFLAG_HDR | LFLAG_YUV)) != 0 && sde_kept == 0 && max_hw >= 2);
                if keep_sde && (self.cycle_forced_gpu & (1u32 << i)) == 0 {
                    sde_kept += 1;
                } else {
                    gpu_mask |= 1u32 << i;
                }
            }
            i += 1;
        }
        if gpu_mask == 0 {
            return self.build_sde_only(frame, n, visible, rc_mask);
        }
        // Ensure contiguity for non-secure layers
        if let Some((lo, hi)) = Self::band_bounds(n, gpu_mask) {
            let mut k = lo;
            while k <= hi {
                if visible[k] && !rc_mask[k] && (frame.layers[k].flags & LFLAG_SECURE) == 0 {
                    gpu_mask |= 1u32 << k;
                }
                k += 1;
            }
        }
        self.emit_mixed_plan(frame, n, visible, rc_mask, gpu_mask, STRAT_SAFE_MODE)
    }

    fn build_gpu_only(
        &mut self,
        frame: &YasStrategyFrameIn,
        n: usize,
        visible: &[bool; MAX_STRATEGY_LAYERS],
        rc_mask: &[bool; MAX_STRATEGY_LAYERS],
        kind: u8,
    ) -> YasStrategyPlanOut {
        let mut gpu_mask = 0u32;
        let mut i = 0usize;
        while i < n {
            if visible[i] && !rc_mask[i] && (frame.layers[i].flags & LFLAG_SECURE) == 0 {
                gpu_mask |= 1u32 << i;
            }
            i += 1;
        }
        self.emit_mixed_plan(frame, n, visible, rc_mask, gpu_mask, kind)
    }

    fn emit_mixed_plan(
        &mut self,
        frame: &YasStrategyFrameIn,
        n: usize,
        visible: &[bool; MAX_STRATEGY_LAYERS],
        rc_mask: &[bool; MAX_STRATEGY_LAYERS],
        gpu_mask: u32,
        kind: u8,
    ) -> YasStrategyPlanOut {
        let mut out = YasStrategyPlanOut::default();
        if gpu_mask != 0 && frame.gpu_target_index < 0 {
            out.error = DisplayError_kErrorParameters;
            return out;
        }

        let mut hw = 0usize;
        let mut fbt_emitted = false;
        let mut fb_crop = YasRect::ZERO;

        let mut i = 0usize;
        while i < n {
            if rc_mask[i] {
                out.layer_comp[i] = LayerComposition_kCompositionSDE;
            } else if !visible[i] {
                out.layer_comp[i] = LayerComposition_kCompositionNone;
            } else if (gpu_mask & (1u32 << i)) != 0 {
                out.layer_comp[i] = LayerComposition_kCompositionGPU;
                fb_crop = fb_crop.union(frame.layers[i].dst_rect);
                if !fbt_emitted {
                    out.fbt_hw_pos = hw as u8;
                    out.hw_indices[hw] = frame.gpu_target_index;
                    hw += 1;
                    fbt_emitted = true;
                }
            } else {
                let comp = if (frame.layers[i].flags & LFLAG_CURSOR) != 0 {
                    LayerComposition_kCompositionCursor
                } else {
                    LayerComposition_kCompositionSDE
                };
                out.layer_comp[i] = comp;
                out.hw_indices[hw] = i as i32;
                hw += 1;
            }
            i += 1;
        }

        // Clamp fb_crop to display bounds (or full screen if invalid)
        let fb_w = if self.cfg.fb_w > 0 { self.cfg.fb_w } else { self.cfg.mixer_w } as f32;
        let fb_h = if self.cfg.fb_h > 0 { self.cfg.fb_h } else { self.cfg.mixer_h } as f32;
        let full = YasRect::new(0.0, 0.0, fb_w, fb_h);
        out.fb_crop_rect = if fb_crop.is_valid() {
            let clamped = fb_crop.intersect(full);
            if clamped.is_valid() { clamped } else { full }
        } else {
            full
        };

        out.has_gpu_layers = if fbt_emitted { 1 } else { 0 };
        out.hw_count = hw as u8;
        out.strategy_kind = if fbt_emitted { kind } else { STRAT_SDE_ONLY };
        out.error = DisplayError_kErrorNone;
        self.last_plan = out;
        out
    }

    fn band_bounds(n: usize, mask: u32) -> Option<(usize, usize)> {
        let mut lo = None;
        let mut hi = 0usize;
        let mut i = 0usize;
        while i < n {
            if (mask & (1u32 << i)) != 0 {
                if lo.is_none() {
                    lo = Some(i);
                }
                hi = i;
            }
            i += 1;
        }
        lo.map(|l| (l, hi))
    }

    fn count_hw_for_band(
        n: usize,
        visible: &[bool; MAX_STRATEGY_LAYERS],
        rc_mask: &[bool; MAX_STRATEGY_LAYERS],
        gpu_mask: u32,
    ) -> usize {
        let mut hw = 0usize;
        let mut has_gpu = false;
        let mut i = 0usize;
        while i < n {
            if visible[i] && !rc_mask[i] {
                if (gpu_mask & (1u32 << i)) != 0 {
                    has_gpu = true;
                } else {
                    hw += 1;
                }
            }
            i += 1;
        }
        hw + if has_gpu { 1 } else { 0 }
    }

    fn pick_demote_victim(
        &self,
        frame: &YasStrategyFrameIn,
        n: usize,
        visible: &[bool; MAX_STRATEGY_LAYERS],
        rc_mask: &[bool; MAX_STRATEGY_LAYERS],
        gpu_mask: u32,
    ) -> Option<usize> {
        let mut best_idx = None;
        let mut best_prio = u32::MAX;
        let mut i = 0usize;
        while i < n {
            if visible[i]
                && !rc_mask[i]
                && (gpu_mask & (1u32 << i)) == 0
                && (frame.layers[i].flags & LFLAG_SECURE) == 0
            {
                let p = Self::sde_priority(&frame.layers[i]);
                if p < best_prio {
                    best_prio = p;
                    best_idx = Some(i);
                }
            }
            i += 1;
        }
        best_idx
    }

    fn find_prev_sde(
        lo: usize,
        visible: &[bool; MAX_STRATEGY_LAYERS],
        rc_mask: &[bool; MAX_STRATEGY_LAYERS],
        gpu_mask: u32,
        frame: &YasStrategyFrameIn,
    ) -> Option<usize> {
        let mut i = lo;
        while i > 0 {
            i -= 1;
            if visible[i]
                && !rc_mask[i]
                && (gpu_mask & (1u32 << i)) == 0
                && (frame.layers[i].flags & LFLAG_SECURE) == 0
            {
                return Some(i);
            }
        }
        None
    }

    fn find_next_sde(
        hi: usize,
        n: usize,
        visible: &[bool; MAX_STRATEGY_LAYERS],
        rc_mask: &[bool; MAX_STRATEGY_LAYERS],
        gpu_mask: u32,
        frame: &YasStrategyFrameIn,
    ) -> Option<usize> {
        let mut i = hi + 1;
        while i < n {
            if visible[i]
                && !rc_mask[i]
                && (gpu_mask & (1u32 << i)) == 0
                && (frame.layers[i].flags & LFLAG_SECURE) == 0
            {
                return Some(i);
            }
            i += 1;
        }
        None
    }
}

/// Ensures `LayerComposition_kCompositionGPUTarget` symbol stays linked/verified.
pub const GPU_TARGET_COMP: i32 = LayerComposition_kCompositionGPUTarget;
