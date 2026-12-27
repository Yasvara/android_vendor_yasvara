// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Pure `#![no_std]` Rust Direct Vulkan 1.3 Kaca Blur & High-Res Optical Glass Engine.
//!
//! Replaces AOSP's low-resolution 0.25x Skia blur loop with a zero-allocation, inline-recorded
//! Vulkan 1.3 dual-output pyramid running directly inside SurfaceFlinger's primary
//! `VkCommandBuffer`:
//!   - **Output 0 (`slot 0`, 0.5x = `640×1386` on `onyx`):** Zero-drift C1 Hermite-blended
//!     Dual-Kawase backdrop bokeh (calibrated to iOS 27 `overlayBackground`).
//!   - **Output 1 (`slot 4`, 0.5x = `640×1386` on `onyx`):** Dedicated 9-tap Golden-Angle
//!     Isotropic Optical Disk glass buffer preserved BEFORE heavy `L2..L4` passes overwrite
//!     `slot 0`, giving every `ARCH_IOS27_GLASS` card silky high-res optical clarity + vivid
//!     color transmission while the bevel refracts full-resolution `1.0x` (`1280×2772`) caustics!
//!
//! Zero heap allocations, zero `std`, zero extra `vkQueueSubmit`, Adreno TBDR `LOAD_OP_DONT_CARE`.

use core::ffi::c_void;

use crate::spv_shaders::{
    SPV_FULLSCREEN_TRI_VERT, SPV_HALF_DOWN_FRAG, SPV_KACA_CRISP_GLASS_FRAG, SPV_KACA_UP_FRAG,
    SPV_QUARTER_DOWN_FRAG, SPV_STOCK_UP_FRAG,
};

pub const YAS_KACA_VK_MAX_PASSES: usize = 12;
pub const YAS_KACA_VK_MAX_SLOTS: usize = 5; // slots 0..3 = L1..L4 pyramid, slot 4 = crisp optical glass
pub const YAS_KACA_VK_CRISP_SLOT: u8 = 4;
pub const YAS_KACA_VK_SRC_INPUT: u8 = 255;

/// Embedded Vulkan 1.3 SPIR-V shader IDs exported via `yasvara_kaca_get_spv()`.
pub const YAS_KACA_SPV_FULLSCREEN_VERT: u32 = 0;
pub const YAS_KACA_SPV_QUARTER_DOWN_FRAG: u32 = 1;
pub const YAS_KACA_SPV_HALF_DOWN_FRAG: u32 = 2;
pub const YAS_KACA_SPV_STOCK_UP_FRAG: u32 = 3;
pub const YAS_KACA_SPV_KACA_UP_FRAG: u32 = 4;
pub const YAS_KACA_SPV_CRISP_GLASS_FRAG: u32 = 5;

/// Pipeline table indices passed inside `YasKacaVkExecCtx`.
pub const YAS_KACA_PIPE_QUARTER_DOWN: u8 = 0;
pub const YAS_KACA_PIPE_HALF_DOWN: u8 = 1;
pub const YAS_KACA_PIPE_STOCK_UP: u8 = 2;
pub const YAS_KACA_PIPE_KACA_UP: u8 = 3;
pub const YAS_KACA_PIPE_CRISP_GLASS: u8 = 4;
pub const YAS_KACA_NUM_PIPES: usize = 5;

const VK_STRUCTURE_TYPE_RENDER_PASS_BEGIN_INFO: u32 = 43;
const VK_SUBPASS_CONTENTS_INLINE: u32 = 0;
const VK_PIPELINE_BIND_POINT_GRAPHICS: u32 = 0;
const VK_SHADER_STAGE_FRAGMENT_BIT: u32 = 0x0000_0010;

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct YasKacaVkQuery {
    pub src_w: u32,
    pub src_h: u32,
    pub blur_rect_left: f32,
    pub blur_rect_top: f32,
    pub level_low: u32,
    pub level_high: u32,
    pub offset_low: f32,
    pub offset_high: f32,
    pub octave_blend_weight: f32,
    pub want_crisp_glass: u32, // 1 = emit Pass 0.5 isotropic 9-tap optical disk into slot 4
    pub crisp_step_px: f32,    // 9-tap optical disk radius in L1 (0.5x) texels (e.g. 1.85)
    pub _pad: u32,
    pub level_width: [u32; 4],
    pub level_height: [u32; 4],
    pub level_clamp_max_x: [f32; 4],
    pub level_clamp_max_y: [f32; 4],
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct YasKacaVkPass {
    pub src_slot: u8,
    pub dst_slot: u8,
    pub shader: u8,
    pub blend_src_over: u8,
    pub dst_w: u32,
    pub dst_h: u32,
    pub uv_scale_x: f32,
    pub uv_scale_y: f32,
    pub uv_bias_x: f32,
    pub uv_bias_y: f32,
    pub clamp_min_x: f32,
    pub clamp_min_y: f32,
    pub clamp_max_x: f32,
    pub clamp_max_y: f32,
    pub step_scale_x: f32,
    pub step_scale_y: f32,
    pub cross_fade: f32,
    pub weighted_cross_fade: f32,
}

#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct YasKacaVkPlan {
    pub pass_count: u8,
    pub max_slot: u8,
    pub has_crisp_glass: u8,
    pub valid: u8,
    pub output_inv_scale: f32,
    pub passes: [YasKacaVkPass; YAS_KACA_VK_MAX_PASSES],
}

impl Default for YasKacaVkPlan {
    fn default() -> Self {
        Self {
            pass_count: 0,
            max_slot: 0,
            has_crisp_glass: 0,
            valid: 0,
            output_inv_scale: 2.0,
            passes: [YasKacaVkPass::default(); YAS_KACA_VK_MAX_PASSES],
        }
    }
}

/// 64-byte push-constant layout matching all 5 Vulkan 1.3 SPIR-V fragment shaders.
#[repr(C)]
#[derive(Copy, Clone)]
struct VkPushConstants {
    uv_scale_x: f32,
    uv_scale_y: f32,
    uv_bias_x: f32,
    uv_bias_y: f32,
    clamp_min_x: f32,
    clamp_min_y: f32,
    clamp_max_x: f32,
    clamp_max_y: f32,
    step_scale_x: f32,
    step_scale_y: f32,
    inv_src_w: f32,
    inv_src_h: f32,
    cross_fade: f32,
    weighted_fade: f32,
    pad0: f32,
    pad1: f32,
}

#[repr(C)]
#[derive(Copy, Clone)]
struct VkOffset2D {
    x: i32,
    y: i32,
}

#[repr(C)]
#[derive(Copy, Clone)]
struct VkExtent2D {
    width: u32,
    height: u32,
}

#[repr(C)]
#[derive(Copy, Clone)]
struct VkRect2D {
    offset: VkOffset2D,
    extent: VkExtent2D,
}

#[repr(C)]
#[derive(Copy, Clone)]
struct VkViewport {
    x: f32,
    y: f32,
    width: f32,
    height: f32,
    min_depth: f32,
    max_depth: f32,
}

#[repr(C)]
struct VkRenderPassBeginInfo {
    s_type: u32,
    p_next: *const c_void,
    render_pass: u64,
    framebuffer: u64,
    render_area: VkRect2D,
    clear_value_count: u32,
    p_clear_values: *const c_void,
}

pub type PfnVkCmdBeginRenderPass =
    unsafe extern "C" fn(*mut c_void, *const c_void, u32);
pub type PfnVkCmdEndRenderPass = unsafe extern "C" fn(*mut c_void);
pub type PfnVkCmdBindPipeline = unsafe extern "C" fn(*mut c_void, u32, u64);
pub type PfnVkCmdSetViewport = unsafe extern "C" fn(*mut c_void, u32, u32, *const c_void);
pub type PfnVkCmdSetScissor = unsafe extern "C" fn(*mut c_void, u32, u32, *const c_void);
pub type PfnVkCmdBindDescriptorSets =
    unsafe extern "C" fn(*mut c_void, u32, u64, u32, u32, *const u64, u32, *const u32);
pub type PfnVkCmdPushConstants =
    unsafe extern "C" fn(*mut c_void, u64, u32, u32, u32, *const c_void);
pub type PfnVkCmdDraw = unsafe extern "C" fn(*mut c_void, u32, u32, u32, u32);

#[repr(C)]
#[derive(Copy, Clone)]
pub struct YasKacaVkSlotBinding {
    pub framebuffer: u64,
    pub desc_set: u64,
    pub width: u32,
    pub height: u32,
}

#[repr(C)]
pub struct YasKacaVkExecCtx {
    pub cmd: *mut c_void,
    pub pipeline_layout: u64,
    pub render_pass_discard: u64,
    pub render_pass_load: u64,
    pub pipelines_src: [u64; YAS_KACA_NUM_PIPES],
    pub pipelines_over: [u64; YAS_KACA_NUM_PIPES],
    pub input_desc_set: u64,
    pub input_width: u32,
    pub input_height: u32,
    pub slot_count: u32,
    pub _pad: u32,
    pub slots: [YasKacaVkSlotBinding; YAS_KACA_VK_MAX_SLOTS],
    pub cmd_begin_render_pass: Option<PfnVkCmdBeginRenderPass>,
    pub cmd_end_render_pass: Option<PfnVkCmdEndRenderPass>,
    pub cmd_bind_pipeline: Option<PfnVkCmdBindPipeline>,
    pub cmd_set_viewport: Option<PfnVkCmdSetViewport>,
    pub cmd_set_scissor: Option<PfnVkCmdSetScissor>,
    pub cmd_bind_descriptor_sets: Option<PfnVkCmdBindDescriptorSets>,
    pub cmd_push_constants: Option<PfnVkCmdPushConstants>,
    pub cmd_draw: Option<PfnVkCmdDraw>,
}

/// Returns a static reference to the embedded Vulkan 1.3 SPIR-V bytecode for `shader_id`.
#[inline]
pub fn get_spv_words(shader_id: u32) -> Option<&'static [u32]> {
    match shader_id {
        YAS_KACA_SPV_FULLSCREEN_VERT => Some(&SPV_FULLSCREEN_TRI_VERT),
        YAS_KACA_SPV_QUARTER_DOWN_FRAG => Some(&SPV_QUARTER_DOWN_FRAG),
        YAS_KACA_SPV_HALF_DOWN_FRAG => Some(&SPV_HALF_DOWN_FRAG),
        YAS_KACA_SPV_STOCK_UP_FRAG => Some(&SPV_STOCK_UP_FRAG),
        YAS_KACA_SPV_KACA_UP_FRAG => Some(&SPV_KACA_UP_FRAG),
        YAS_KACA_SPV_CRISP_GLASS_FRAG => Some(&SPV_KACA_CRISP_GLASS_FRAG),
        _ => None,
    }
}

/// Pure Rust dual-output Kaca Vulkan 1.3 blur & crisp-optical-glass planner.
pub fn plan_kaca_vk(q: &YasKacaVkQuery, out: &mut YasKacaVkPlan) {
    *out = YasKacaVkPlan::default();
    if q.src_w == 0 || q.src_h == 0 || q.level_low == 0 || q.level_low > 4 {
        return;
    }

    let level_low = q.level_low as usize;
    let level_high = (q.level_high as usize).clamp(level_low, 4);
    let skip_low = q.octave_blend_weight >= 0.995 && level_high > level_low;
    let skip_high = q.octave_blend_weight <= 0.005 || level_high <= level_low;
    let do_blend = !skip_low && !skip_high;
    let max_needed_level = if skip_high { level_low } else { level_high }; // 1..=4

    let down_offset = if skip_high {
        q.offset_low
    } else if skip_low {
        q.offset_high
    } else {
        q.offset_low + (q.offset_high - q.offset_low) * q.octave_blend_weight
    };

    let mut p = 0usize;

    // Pass 0: input (full native 1280x2772) -> slot 0 (half-res L1 640x1386, zero-drift 5-tap).
    // When crisp optical glass is requested, use gentle offset 0.85 on the L0->L1 step so slot 4
    // receives razor-clean optical detail without diamond Kawase artifacts!
    let l0_down_offset = if q.want_crisp_glass != 0 {
        if down_offset < 1.0 { down_offset } else { 0.85 }
    } else {
        down_offset
    };
    {
        let src_clamp_x = (q.src_w as f32) - 0.5;
        let src_clamp_y = (q.src_h as f32) - 0.5;
        out.passes[p] = YasKacaVkPass {
            src_slot: YAS_KACA_VK_SRC_INPUT,
            dst_slot: 0,
            shader: YAS_KACA_PIPE_HALF_DOWN,
            blend_src_over: 0,
            dst_w: q.level_width[0].max(1),
            dst_h: q.level_height[0].max(1),
            uv_scale_x: 2.0,
            uv_scale_y: 2.0,
            uv_bias_x: q.blur_rect_left,
            uv_bias_y: q.blur_rect_top,
            clamp_min_x: q.blur_rect_left + 0.5,
            clamp_min_y: q.blur_rect_top + 0.5,
            clamp_max_x: q.blur_rect_left + src_clamp_x,
            clamp_max_y: q.blur_rect_top + src_clamp_y,
            step_scale_x: l0_down_offset,
            step_scale_y: l0_down_offset,
            cross_fade: 1.0,
            weighted_cross_fade: 0.125,
        };
        p += 1;
    }

    // Passes 1..max_needed_level-1: downsample L1 -> L2 -> L3 -> L4
    let mut i = 1usize;
    while i < max_needed_level {
        if p >= YAS_KACA_VK_MAX_PASSES {
            return;
        }
        out.passes[p] = YasKacaVkPass {
            src_slot: (i - 1) as u8,
            dst_slot: i as u8,
            shader: YAS_KACA_PIPE_HALF_DOWN,
            blend_src_over: 0,
            dst_w: q.level_width[i].max(1),
            dst_h: q.level_height[i].max(1),
            uv_scale_x: 2.0,
            uv_scale_y: 2.0,
            uv_bias_x: 0.0,
            uv_bias_y: 0.0,
            clamp_min_x: 0.5,
            clamp_min_y: 0.5,
            clamp_max_x: q.level_clamp_max_x[i - 1],
            clamp_max_y: q.level_clamp_max_y[i - 1],
            step_scale_x: down_offset,
            step_scale_y: down_offset,
            cross_fade: 1.0,
            weighted_cross_fade: 0.125,
        };
        p += 1;
        i += 1;
    }

    // Pass 1.5 (Snapdragon 8s Gen 4 High-Res Optical Glass -> slot 4, 640x1386):
    // Capture a dedicated silky 9-tap Golden-Angle Isotropic Disk buffer in slot 4 right BEFORE
    // heavy L3/L4 upsample passes overwrite slots 1 and 0:
    //  - When Control Center / heavy blur is active (`max_needed_level >= 3`, radius >= ~24 px),
    //    source from `L2` (slot 1, 320x693) with step=2.65 -> exact ~25 px (`8.0 pt`) silky
    //    iOS 27 `overlayBackground` optical bokeh (ZERO sharp background text inside CC tiles,
    //    yet 2x richer & cleaner than the heavy 68 px backdrop!).
    //  - When small/clear blur is active (`max_needed_level <= 2`), source from `L1` (slot 0,
    //    640x1386) for crisp clear optical refraction (Lock Screen discs / Home Dock).
    let emit_crisp = q.want_crisp_glass != 0;
    if emit_crisp {
        if p >= YAS_KACA_VK_MAX_PASSES {
            return;
        }
        // Align L2 bokeh crossover with `lib.rs` Clear Liquid Lens (`r <= 18 px`, `w < 0.50` at L3)
        // vs Bokeh Liquid Glass (`r > 18 px`, e.g. App Library pods 42 px & Control Center 68 px):
        //  - r <= 18 px (Home Dock 12 px, Search Pill 16 px) -> L1 (640x1386) crisp optical glass.
        //  - r >= 20 px (App Library pods, Control Center)   -> L2 (320x693) silky ~25 px bokeh.
        let use_l2_bokeh =
            max_needed_level >= 4 || (max_needed_level == 3 && q.octave_blend_weight >= 0.50);
        let crisp_src: u8 = if use_l2_bokeh { 1 } else { 0 };
        let crisp_uv_scale: f32 = if use_l2_bokeh { 0.5 } else { 1.0 };
        let crisp_step: f32 = if use_l2_bokeh {
            2.65
        } else if q.crisp_step_px > 0.2 {
            q.crisp_step_px
        } else {
            2.10
        };
        let clamp_idx = crisp_src as usize;
        out.passes[p] = YasKacaVkPass {
            src_slot: crisp_src,
            dst_slot: YAS_KACA_VK_CRISP_SLOT,
            shader: YAS_KACA_PIPE_CRISP_GLASS,
            blend_src_over: 0,
            dst_w: q.level_width[0].max(1),
            dst_h: q.level_height[0].max(1),
            uv_scale_x: crisp_uv_scale,
            uv_scale_y: crisp_uv_scale,
            uv_bias_x: 0.0,
            uv_bias_y: 0.0,
            clamp_min_x: 0.5,
            clamp_min_y: 0.5,
            clamp_max_x: q.level_clamp_max_x[clamp_idx],
            clamp_max_y: q.level_clamp_max_y[clamp_idx],
            step_scale_x: crisp_step,
            step_scale_y: crisp_step,
            cross_fade: 1.0,
            weighted_cross_fade: 1.0,
        };
        p += 1;
    }

    // Upsample reconstruction helper back into slot 0 (640x1386 backdrop bokeh)
    let mut emit_upsample = |start_level: usize, offset: f32, final_alpha: f32| -> bool {
        let mut lvl = start_level - 1;
        while lvl >= 1 {
            if p >= YAS_KACA_VK_MAX_PASSES {
                return false;
            }
            let is_final = lvl == 1;
            let alpha = if is_final { final_alpha } else { 1.0 };
            let d = 0.5 * offset;
            out.passes[p] = YasKacaVkPass {
                src_slot: lvl as u8,
                dst_slot: (lvl - 1) as u8,
                shader: YAS_KACA_PIPE_KACA_UP,
                blend_src_over: if alpha < 1.0 { 1 } else { 0 },
                dst_w: q.level_width[lvl - 1].max(1),
                dst_h: q.level_height[lvl - 1].max(1),
                uv_scale_x: 0.5,
                uv_scale_y: 0.5,
                uv_bias_x: 0.0,
                uv_bias_y: 0.0,
                clamp_min_x: 0.5,
                clamp_min_y: 0.5,
                clamp_max_x: q.level_clamp_max_x[lvl],
                clamp_max_y: q.level_clamp_max_y[lvl],
                step_scale_x: d,
                step_scale_y: d,
                cross_fade: alpha,
                weighted_cross_fade: alpha * (1.0 / 12.0),
            };
            p += 1;
            lvl -= 1;
        }
        true
    };

    if !skip_low && level_low >= 2 && !emit_upsample(level_low, q.offset_low, 1.0) {
        return;
    }
    if skip_low && level_high >= 2 {
        if !emit_upsample(level_high, q.offset_high, 1.0) {
            return;
        }
    } else if do_blend && !emit_upsample(level_high, q.offset_high, q.octave_blend_weight) {
        return;
    }

    out.pass_count = p as u8;
    out.max_slot = if emit_crisp {
        YAS_KACA_VK_CRISP_SLOT
    } else {
        (max_needed_level - 1) as u8
    };
    out.has_crisp_glass = u8::from(emit_crisp);
    out.output_inv_scale = 2.0;
    out.valid = 1;
}

/// Pure Rust inline Vulkan 1.3 command recorder: emits all fullscreen-triangle blur & optical
/// glass passes directly into SurfaceFlinger's primary `VkCommandBuffer`.
///
/// # Safety
/// Caller must ensure `ctx.cmd` is an actively recording Vulkan primary command buffer and all
/// handles/function pointers inside `ctx` are valid for the duration of the recording.
pub unsafe fn record_vk_passes(ctx: &YasKacaVkExecCtx, plan: &YasKacaVkPlan) -> u32 {
    if ctx.cmd.is_null() || plan.valid == 0 || plan.pass_count == 0 {
        return 0;
    }
    let pass_count = plan.pass_count as usize;
    if pass_count > YAS_KACA_VK_MAX_PASSES {
        return 0;
    }
    let slot_count = (ctx.slot_count as usize).min(YAS_KACA_VK_MAX_SLOTS);
    if slot_count == 0 || (plan.max_slot as usize) >= slot_count {
        return 0;
    }

    let (
        Some(begin_rp),
        Some(end_rp),
        Some(bind_pipe),
        Some(set_vp),
        Some(set_scissor),
        Some(bind_desc),
        Some(push_const),
        Some(draw),
    ) = (
        ctx.cmd_begin_render_pass,
        ctx.cmd_end_render_pass,
        ctx.cmd_bind_pipeline,
        ctx.cmd_set_viewport,
        ctx.cmd_set_scissor,
        ctx.cmd_bind_descriptor_sets,
        ctx.cmd_push_constants,
        ctx.cmd_draw,
    )
    else {
        return 0;
    };

    let mut p = 0usize;
    while p < pass_count {
        let pass = &plan.passes[p];
        let dst_idx = pass.dst_slot as usize;
        let shader_idx = pass.shader as usize;
        if dst_idx >= slot_count || shader_idx >= YAS_KACA_NUM_PIPES {
            return 0;
        }

        let pipe = if pass.blend_src_over != 0 {
            ctx.pipelines_over[shader_idx]
        } else {
            ctx.pipelines_src[shader_idx]
        };
        if pipe == 0 {
            return 0;
        }

        let (src_desc, src_w, src_h) = if pass.src_slot == YAS_KACA_VK_SRC_INPUT {
            (ctx.input_desc_set, ctx.input_width.max(1), ctx.input_height.max(1))
        } else {
            let s_idx = pass.src_slot as usize;
            if s_idx >= slot_count {
                return 0;
            }
            let s = &ctx.slots[s_idx];
            (s.desc_set, s.width.max(1), s.height.max(1))
        };
        if src_desc == 0 {
            return 0;
        }

        let dst = &ctx.slots[dst_idx];
        if dst.framebuffer == 0 {
            return 0;
        }
        let dst_w = pass.dst_w.clamp(1, dst.width.max(1));
        let dst_h = pass.dst_h.clamp(1, dst.height.max(1));

        let rp_bi = VkRenderPassBeginInfo {
            s_type: VK_STRUCTURE_TYPE_RENDER_PASS_BEGIN_INFO,
            p_next: core::ptr::null(),
            render_pass: if pass.blend_src_over != 0 {
                ctx.render_pass_load
            } else {
                ctx.render_pass_discard
            },
            framebuffer: dst.framebuffer,
            render_area: VkRect2D {
                offset: VkOffset2D { x: 0, y: 0 },
                extent: VkExtent2D { width: dst_w, height: dst_h },
            },
            clear_value_count: 0,
            p_clear_values: core::ptr::null(),
        };

        let vp = VkViewport {
            x: 0.0,
            y: 0.0,
            width: dst_w as f32,
            height: dst_h as f32,
            min_depth: 0.0,
            max_depth: 1.0,
        };
        let scissor = VkRect2D {
            offset: VkOffset2D { x: 0, y: 0 },
            extent: VkExtent2D { width: dst_w, height: dst_h },
        };
        let pc = VkPushConstants {
            uv_scale_x: pass.uv_scale_x,
            uv_scale_y: pass.uv_scale_y,
            uv_bias_x: pass.uv_bias_x,
            uv_bias_y: pass.uv_bias_y,
            clamp_min_x: pass.clamp_min_x,
            clamp_min_y: pass.clamp_min_y,
            clamp_max_x: pass.clamp_max_x,
            clamp_max_y: pass.clamp_max_y,
            step_scale_x: pass.step_scale_x,
            step_scale_y: pass.step_scale_y,
            inv_src_w: 1.0 / (src_w as f32),
            inv_src_h: 1.0 / (src_h as f32),
            cross_fade: pass.cross_fade,
            weighted_fade: pass.weighted_cross_fade,
            pad0: 0.0,
            pad1: 0.0,
        };

        // SAFETY: per caller contract, all Vulkan handles and command pointers are valid.
        unsafe {
            begin_rp(
                ctx.cmd,
                (&rp_bi as *const VkRenderPassBeginInfo).cast::<c_void>(),
                VK_SUBPASS_CONTENTS_INLINE,
            );
            bind_pipe(ctx.cmd, VK_PIPELINE_BIND_POINT_GRAPHICS, pipe);
            set_vp(ctx.cmd, 0, 1, (&vp as *const VkViewport).cast::<c_void>());
            set_scissor(ctx.cmd, 0, 1, (&scissor as *const VkRect2D).cast::<c_void>());
            bind_desc(
                ctx.cmd,
                VK_PIPELINE_BIND_POINT_GRAPHICS,
                ctx.pipeline_layout,
                0,
                1,
                &src_desc as *const u64,
                0,
                core::ptr::null(),
            );
            push_const(
                ctx.cmd,
                ctx.pipeline_layout,
                VK_SHADER_STAGE_FRAGMENT_BIT,
                0,
                core::mem::size_of::<VkPushConstants>() as u32,
                (&pc as *const VkPushConstants).cast::<c_void>(),
            );
            draw(ctx.cmd, 3, 1, 0, 0);
            end_rp(ctx.cmd);
        }

        p += 1;
    }

    1
}
