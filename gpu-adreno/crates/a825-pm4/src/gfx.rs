//! Adreno Gen8 (`A8XX` / Adreno 825) Graphics PM4 command stream builders:
//! - Static A8XX Graphics Preamble (KMD-safe, never writes blocked regs)
//! - Sysmem Direct Render (`RM6_DIRECT_RENDER`) with `BLIT_EVENT_CLEAR` + VS/FS + `CP_DRAW_INDX_OFFSET`
//! - GMEM 2.375 MiB (`0x260000`) Tiled Binned Render (`RM6_BIN_RENDER_START | USES_GMEM`) + Resolve (`RM6_BIN_RESOLVE | USES_GMEM`)
//! - A8XX CCU/UCHE CPU-readback flush (`CCU_CLEAN_COLOR` -> `CCU_INVALIDATE_COLOR` -> `CCU_RESOLVE_CLEAN` -> `CACHE_CLEAN`)

use a825_hw::gfx::{
    a8xx_bin_cntl, a8xx_bin_size, compute_a825_gmem_bins, draw_initiator, gras_su_cntl,
    pc_vs_input_cntl, rb_blend_cntl, rb_depth_cntl, rb_flag_buffer_pitch, rb_mrt_blend_control,
    rb_mrt_buf_info, rb_mrt_control, rb_mrt_control_full, rb_mrt_gmem_dim,
    rb_resolve_system_buf_info, rb_stencil_cntl, reg_xy, scissor_xy, sp_mrt_blend_cntl, sp_mrt_blend_cntl_full,
    sp_ps_cntl_0, sp_ps_output_cntl_color_only, sp_reg_prog_id_0_face, sp_reg_prog_id_0_unused,
    sp_reg_prog_id_1_persp, sp_reg_prog_id_2_fragcoord, sp_reg_prog_id_2_unused,
    sp_reg_prog_id_3_unused, sp_vs_cntl_0, sp_vs_output_reg_pair,
    sp_vs_vpc_dest_reg, vfd_cntl_0, vfd_cntl_1, vfd_dest_cntl, vfd_fetch_instr_0, vpc_ps_cntl,
    vpc_vs_cntl, A825_VPC_GMEM, A825_VPC_SYSMEM, RB_CCU_CACHE_CNTL_A825_GMEM,
    RB_CCU_CACHE_CNTL_A825_SYSMEM,
};
use a825_hw::{
    fmt, gfx_pm4_op, gfx_reg, gpu_event, load_state6, marker, pm4_op, reg, sp_cs_config,
    sp_cs_const_config, ThreadSize, REGID_UNUSED, SP_UPDATE_CNTL_A8XX_ALL_CS,
};

use crate::CmdStream;

/// UBWC 5.0 metadata plane layout accompanying a pixel buffer at `gpuaddr`.
/// Memory layout: `[meta (0..meta_size)] [pixel data (meta_size..)]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UbwcLayout {
    pub meta_size: u64,
    pub ubwc_pitch: u32,
    pub ubwc_layer_size: u64,
}

impl UbwcLayout {
    pub fn from_ubwc5(layout: &a825_hw::gfx::Ubwc5Layout) -> Self {
        Self {
            meta_size: layout.meta_size,
            ubwc_pitch: layout.meta_pitch,
            ubwc_layer_size: layout.meta_size,
        }
    }
}

/// Parameters for a Graphics render pass (color-only `R8G8B8A8_UNORM`, Linear or UBWC 5.0).
#[derive(Debug, Clone, Copy)]
pub struct GfxRenderTarget {
    pub width: u32,
    pub height: u32,
    pub pitch_bytes: u32,
    pub gpuaddr: u64,
    pub clear_color_rgba8: Option<[u8; 4]>,
    pub ubwc: Option<UbwcLayout>,
    pub hw_fmt: u32,
    pub swap: u32,
    pub srgb: bool,
}

/// Dynamic viewport (`VkViewport` equivalent).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct GfxViewport {
    pub x: f32,
    pub y: f32,
    pub width: f32,
    pub height: f32,
    pub min_depth: f32,
    pub max_depth: f32,
}

/// Dynamic scissor rect (`VkRect2D` equivalent, exclusive `width`/`height`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GfxScissor {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
}

/// Parameters for a VS + FS graphics draw (`vkCmdDraw`).
#[derive(Debug, Clone, Copy)]
pub struct GfxPipelineState {
    pub vs_iova: u64,
    pub vs_instr_blocks_128b: u32,
    pub vs_full_regs: u32,
    pub vs_half_regs: u32,
    pub vs_constlen_vec4: u32,
    pub vs_vertex_id_regid: u32,
    pub vs_pos_regid: u32,
    pub vs_out_color_regid: u32,

    pub fs_iova: u64,
    pub fs_instr_blocks_128b: u32,
    pub fs_full_regs: u32,
    pub fs_half_regs: u32,
    pub fs_constlen_vec4: u32,
    pub fs_ij_persp_regid: u32,
    pub fs_frag_coord_regid: u32,
    pub fs_face_regid: u32,
    pub fs_out_color_regid: u32,
    pub num_varyings_scalar: u32,
    pub fs_flat_mask: u32,
    pub fs_has_color_out: bool,
    pub fs_frag_depth_regid: u32,
}

#[derive(Debug, Clone, Copy)]
pub struct GfxDrawCall {
    pub vertex_count: u32,
    pub instance_count: u32,
    pub first_vertex: u32,
    pub first_instance: u32,
}

/// Depth/stencil attachment target for A8XX Sysmem/GMEM render passes.
#[derive(Debug, Clone, Copy)]
pub struct GfxDepthTarget {
    pub gpuaddr: u64,
    pub pitch_bytes: u32,
    pub array_pitch_bytes: u32,
    pub hw_fmt: u32, // FMT6_Z32_FLOAT (0x4a) or FMT6_Z24_UNORM_S8_UINT (0xa0)
    pub tile_mode: u32,
    pub ubwc: bool,
    pub clear_depth: Option<f32>,
    pub clear_stencil: Option<u8>,
}

/// Depth/stencil test state (`RB_DEPTH_CNTL`, `RB_STENCIL_CNTL`, `GRAS_SU_DEPTH_CNTL`).
#[derive(Debug, Clone, Copy)]
pub struct GfxDepthStencilState {
    pub depth_test_enable: bool,
    pub depth_write_enable: bool,
    pub depth_compare_op: u32, // 0..=7 (VkCompareOp matches A8XX ZFUNC directly!)
    pub depth_bounds_test: bool,
    pub min_depth_bounds: f32,
    pub max_depth_bounds: f32,
    pub stencil_test_enable: bool,
    pub stencil_ref: u8,
    pub stencil_compare_mask: u8,
    pub stencil_write_mask: u8,
    pub stencil_back_ref: u8,
    pub stencil_back_compare_mask: u8,
    pub stencil_back_write_mask: u8,
    pub stencil_front_func: u32,
    pub stencil_front_fail: u32,
    pub stencil_front_pass: u32,
    pub stencil_front_depth_fail: u32,
    pub stencil_back_func: u32,
    pub stencil_back_fail: u32,
    pub stencil_back_pass: u32,
    pub stencil_back_depth_fail: u32,
}

impl Default for GfxDepthStencilState {
    fn default() -> Self {
        Self {
            depth_test_enable: false,
            depth_write_enable: false,
            depth_compare_op: 1, // LESS
            depth_bounds_test: false,
            min_depth_bounds: 0.0,
            max_depth_bounds: 1.0,
            stencil_test_enable: false,
            stencil_ref: 0,
            stencil_compare_mask: 0xff,
            stencil_write_mask: 0xff,
            stencil_back_ref: 0,
            stencil_back_compare_mask: 0xff,
            stencil_back_write_mask: 0xff,
            stencil_front_func: 7, // ALWAYS
            stencil_front_fail: 0, // KEEP
            stencil_front_pass: 0,
            stencil_front_depth_fail: 0,
            stencil_back_func: 7, // ALWAYS
            stencil_back_fail: 0,
            stencil_back_pass: 0,
            stencil_back_depth_fail: 0,
        }
    }
}

/// Color blend state for an MRT attachment (dual-writes `RB_MRT[n]` + `SP_MRT_BLEND_CNTL[n]`).
#[derive(Debug, Clone, Copy)]
pub struct GfxBlendState {
    pub blend_enable: bool,
    pub src_color_factor: u32,
    pub dst_color_factor: u32,
    pub color_blend_op: u32,
    pub src_alpha_factor: u32,
    pub dst_alpha_factor: u32,
    pub alpha_blend_op: u32,
    pub color_write_mask: u32,
    pub blend_constants: [f32; 4],
}

impl Default for GfxBlendState {
    fn default() -> Self {
        Self {
            blend_enable: false,
            src_color_factor: 1, // ONE
            dst_color_factor: 0, // ZERO
            color_blend_op: 0,   // ADD
            src_alpha_factor: 1,
            dst_alpha_factor: 0,
            alpha_blend_op: 0,
            color_write_mask: 0xf,
            blend_constants: [0.0; 4],
        }
    }
}

/// Rasterizer cull / front-face / polygon-offset state (`GRAS_SU_CNTL`).
#[derive(Debug, Clone, Copy, Default)]
pub struct GfxRasterState {
    pub cull_front: bool,
    pub cull_back: bool,
    pub ccw_is_front: bool,
    pub poly_offset_enable: bool,
}

/// VFD vertex buffer binding (`VFD_VERTEX_BUFFER[i]`).
#[derive(Debug, Clone, Copy)]
pub struct GfxVertexBinding {
    pub binding: u32,
    pub base_iova: u64,
    pub size_bytes: u32,
    pub stride: u32,
}

/// VFD vertex attribute decode instruction (`VFD_FETCH_INSTR[i]` + `VFD_DEST_CNTL[i]`).
#[derive(Debug, Clone, Copy)]
pub struct GfxVertexAttr {
    pub binding: u32,
    pub offset: u32,
    pub hw_fmt: u32,
    pub swap: u32,
    pub is_float: bool,
    pub instanced: bool,
    pub step_rate: u32,
    pub dst_regid: u32,
    pub writemask: u32,
}

/// Indexed draw call (`CP_DRAW_INDX_OFFSET` with `DI_SRC_SEL_DMA = 0`).
#[derive(Debug, Clone, Copy)]
pub struct GfxIndexedDrawCall {
    pub index_buffer_iova: u64,
    pub index_size_32bit: bool,
    pub index_count: u32,
    pub instance_count: u32,
    pub first_index: u32,
    pub vertex_offset: i32,
    pub first_instance: u32,
    pub max_indices: u32,
    pub prim_type: u32,
}

/// Indirect / Multi-draw indirect call (`CP_DRAW_INDIRECT_MULTI = 0x2a`).
#[derive(Debug, Clone, Copy)]
pub struct GfxIndirectDraw {
    pub opcode: u32, // fmt::INDIRECT_OP_*
    pub prim_type: u32,
    pub draw_count: u32,
    pub indirect_iova: u64,
    pub stride: u32,
    pub count_iova: Option<u64>,
    pub index_buffer_iova: Option<(u64, u32, bool)>, // (iova, max_indices, is_32bit)
}

/// Either a non-indexed or indexed draw call inside a multi-draw render pass.
#[derive(Debug, Clone)]
pub enum GfxDrawKind {
    NonIndexed(GfxDrawCall),
    Indexed(GfxIndexedDrawCall),
}

/// Complete per-draw state snapshot for multi-draw render passes.
#[derive(Debug, Clone)]
pub struct GfxDrawItem {
    pub pipeline: GfxPipelineState,
    pub draw: GfxDrawKind,
    pub viewport: Option<GfxViewport>,
    pub scissor: Option<GfxScissor>,
    pub vs_consts: Option<[u32; 128]>,
    pub fs_consts: Option<[u32; 128]>,
    pub vfd_bindings: Vec<GfxVertexBinding>,
    pub vfd_attrs: Vec<GfxVertexAttr>,
    pub depth_stencil: Option<GfxDepthStencilState>,
    pub blend: Option<GfxBlendState>,
    pub raster: Option<GfxRasterState>,
    pub bindless_bases: [u64; 4],
}

/// Hardware A2D 2D copy / scaled blit descriptor (`CP_BLIT = 0x2c`).
#[derive(Debug, Clone, Copy)]
pub struct GfxA2dBlit {
    pub src_iova: u64,
    pub src_pitch: u32,
    pub src_width: u32,
    pub src_height: u32,
    pub src_hw_fmt: u32,
    pub src_tile_mode: u32,
    pub src_swap: u32,
    pub dst_iova: u64,
    pub dst_pitch: u32,
    pub dst_width: u32,
    pub dst_height: u32,
    pub dst_hw_fmt: u32,
    pub dst_tile_mode: u32,
    pub dst_swap: u32,
    pub src_rect: [u32; 4], // [xmin, ymin, xmax_incl, ymax_incl]
    pub dst_rect: [u32; 4], // [xmin, ymin, xmax_incl, ymax_incl]
    pub linear_filter: bool,
}

impl CmdStream {
    /// Emit `CP_SET_MARKER` (`0x65`). On A8XX, `USES_GMEM` is bit 7 (`0x80`).
    pub fn emit_set_marker(&mut self, mode: u32) {
        self.emit_pkt7(gfx_pm4_op::CP_SET_MARKER, 1);
        self.emit(mode);
    }

    /// Emit `CP_EVENT_WRITE7` (`0x46`) with an A8XX GPU event ID (`gpu_event::*`).
    pub fn emit_event_write7(&mut self, event: u32) {
        self.emit_pkt7(pm4_op::CP_EVENT_WRITE7, 1);
        self.emit(event & 0xff);
    }

    /// Emit `CP_SET_MODE` (`0x63`).
    pub fn emit_set_mode(&mut self, mode: u32) {
        self.emit_pkt7(gfx_pm4_op::CP_SET_MODE, 1);
        self.emit(mode);
    }

    /// Emit `CP_SET_VISIBILITY_OVERRIDE` (`0x64`).
    pub fn emit_set_visibility_override(&mut self, enable: bool) {
        self.emit_pkt7(gfx_pm4_op::CP_SET_VISIBILITY_OVERRIDE, 1);
        self.emit(enable as u32);
    }

    /// Emit `CP_SKIP_IB2_ENABLE_GLOBAL` (`0x1d`).
    pub fn emit_skip_ib2_global(&mut self, enable: bool) {
        self.emit_pkt7(gfx_pm4_op::CP_SKIP_IB2_ENABLE_GLOBAL, 1);
        self.emit(enable as u32);
    }

    /// Emit `CP_THREAD_CONTROL` (`0x17`): `1=BR`, `2=BV`, `3=BOTH`, bit 27 = `CONCURRENT_BIN_DISABLE`.
    pub fn emit_thread_control(&mut self, flags: u32) {
        self.emit_pkt7(gfx_pm4_op::CP_THREAD_CONTROL, 1);
        self.emit(flags);
    }

    /// Program A8XX mandatory VPC/PC GMEM attribute & position buffer carveouts.
    pub fn emit_vpc_gmem_buffers(&mut self, gmem: bool) {
        let cfg = if gmem { &A825_VPC_GMEM } else { &A825_VPC_SYSMEM };
        self.emit_reg(gfx_reg::VPC_ATTR_BUF_GMEM_SIZE, cfg.attr_size);
        self.emit_reg(gfx_reg::VPC_ATTR_BUF_GMEM_BASE, cfg.attr_base);
        self.emit_reg(gfx_reg::PC_ATTR_BUF_GMEM_SIZE, cfg.attr_size);
        self.emit_reg(gfx_reg::VPC_POS_BUF_GMEM_SIZE, cfg.pos_size);
        self.emit_reg(gfx_reg::VPC_POS_BUF_GMEM_BASE, cfg.pos_base);
        self.emit_reg(gfx_reg::PC_POS_BUF_GMEM_SIZE, cfg.pos_size);
        self.emit_reg(gfx_reg::VPC_BV_POS_BUF_GMEM_SIZE, cfg.bv_pos_size);
        self.emit_reg(gfx_reg::VPC_BV_POS_BUF_GMEM_BASE, cfg.bv_pos_base);
        self.emit_reg(gfx_reg::PC_BV_POS_BUF_GMEM_SIZE, cfg.bv_pos_size);
    }

    /// Emit Adreno Gen8 (`A8XX`) static graphics preamble.
    /// Verified against Mesa 26.3 `tu6_init_static_regs<A8XX>`.
    /// NEVER writes KMD-blocked registers (`RB_DBG_ECO_CNTL`, `RB_RBP_CNTL`, `RB_UNKNOWN_8E09`, `SP_NC_MODE_CNTL_2`).
    pub fn emit_gfx_preamble(&mut self) {
        self.emit_thread_control(3); // CP_SET_THREAD_BOTH
        self.emit_event_write7(gpu_event::CCU_INVALIDATE_COLOR);
        self.emit_event_write7(gpu_event::CCU_INVALIDATE_DEPTH);
        self.emit_event_write7(gpu_event::CACHE_INVALIDATE);
        self.emit_wait_for_idle();

        self.emit_reg(reg::SP_UPDATE_CNTL, SP_UPDATE_CNTL_A8XX_ALL_CS);
        self.emit_wait_for_idle();

        // GRAS static setup (A8XX offsets)
        self.emit_reg(gfx_reg::GRAS_MODE_CNTL, 0x2);
        self.emit_reg(gfx_reg::GRAS_SU_RENDER_CNTL, 0x0);
        self.emit_reg(gfx_reg::GRAS_VRS_CONFIG, 0x0);
        self.emit_reg(gfx_reg::GRAS_SC_CNTL, 0x0);
        self.emit_reg(gfx_reg::GRAS_SC_SCREEN_SCISSOR_CNTL, 0x0);
        self.emit_reg(gfx_reg::GRAS_CL_GUARDBAND_CLIP_ADJ, 0x0);

        // RB & GRAS static setup (explicitly disable LRZ & depth plane to avoid stale GPC state)
        self.emit_reg(gfx_reg::GRAS_LRZ_CNTL, 0x0);
        self.emit_reg(gfx_reg::GRAS_LRZ_CNTL2, 0x0);
        self.emit_reg(gfx_reg::GRAS_LRZ_PS_INPUT_CNTL, 0x0);
        self.emit_reg(gfx_reg::GRAS_SU_DEPTH_PLANE_CNTL, 0x0);
        self.emit_reg(gfx_reg::RB_RENDER_CNTL, 0x0);
        self.emit_reg(gfx_reg::RB_VRS_CONFIG, 0x0);
        self.emit_reg(gfx_reg::RB_MODE_CNTL, 0x10);
        self.emit_reg(gfx_reg::RB_ALPHA_TEST_CNTL, 0x0);
        self.emit_reg(gfx_reg::RB_LRZ_CNTL, 0x0);
        self.emit_reg(gfx_reg::RB_LRZ_CNTL2, 0x0);
        self.emit_reg(gfx_reg::RB_DEPTH_PLANE_CNTL, 0x0);
        self.emit_reg(gfx_reg::RB_RESOLVE_CNTL_5, 0x1);
        self.emit_reg(gfx_reg::RB_DEPTH_CNTL, 0x0);
        self.emit_reg(gfx_reg::RB_STENCIL_CNTL, 0x0);
        self.emit_reg(gfx_reg::RB_DITHER_CNTL, 0x0);
        self.emit_reg(gfx_reg::SP_DITHER_CNTL, 0x0);
        self.emit_reg(gfx_reg::SP_RENDER_CNTL, 0x0);
        self.emit_reg(gfx_reg::SP_VRS_CONFIG, 0x0);

        // VPC static setup (A8XX offsets)
        self.emit_reg(gfx_reg::VPC_SO_OVERRIDE, 0x1);
        self.emit_reg(gfx_reg::VPC_RAST_STREAM_CNTL, 0x0);
        self.emit_reg(gfx_reg::VPC_REPLACE_MODE_CNTL, 0x0);
        self.emit_reg(gfx_reg::VPC_ROTATION_CNTL, 0x0);
        self.emit_reg(gfx_reg::VPC_GS_CNTL, 0x0);
        self.emit_reg(gfx_reg::VPC_DS_CNTL, 0x0);

        // PC static setup (A8XX offsets)
        self.emit_reg(gfx_reg::PC_UNKNOWN_980B, 0x0080_0280);
        self.emit_reg(gfx_reg::PC_MODE_CNTL, 0x3f00);
        self.emit_reg(gfx_reg::PC_CNTL, 0x0);
        self.emit_reg(gfx_reg::PC_GS_CNTL, 0x0);
        self.emit_reg(gfx_reg::PC_HS_CNTL, 0x0);
        self.emit_reg(gfx_reg::PC_DS_CNTL, 0x0);
        self.emit_reg(gfx_reg::VPC_PC_CNTL, 0x0);
        self.emit_reg(gfx_reg::PC_STEREO_RENDERING_CNTL, 0x6); // DISABLEMULTIPOS | VIEWS=1
        self.emit_reg(gfx_reg::VPC_STEREO_RENDERING_CNTL, 0x6);
        self.emit_reg(gfx_reg::VFD_STEREO_RENDERING_CNTL, 0x6);
        self.emit_reg(gfx_reg::PC_STEREO_RENDERING_VIEWMASK, 0x0);
        self.emit_reg(gfx_reg::PC_RESTART_INDEX, 0xffff_ffff);

        // VFD static setup
        self.emit_reg(gfx_reg::VFD_RENDER_MODE, 0x0);
        self.emit_reg(gfx_reg::VFD_MODE_CNTL, 0x3); // add index/instance offsets

        // SP static setup (NOTE: SP_NC_MODE_CNTL_2 0xae04 is KMD-protected on SM8735!)
        self.emit_reg(gfx_reg::SP_ALPHA_TEST_CNTL, 0x0);
        self.emit_reg(gfx_reg::SP_MODE_CNTL, 0x5);
        self.emit_reg(gfx_reg::SP_HLSQ_MODE_CNTL, 0x0);
        self.emit_reg(gfx_reg::SP_GFX_USIZE, 0x0);

        // TPL1 static setup
        self.emit_reg(gfx_reg::TPL1_PS_ROTATION_CNTL, 0x4);
        self.emit_reg(gfx_reg::TPL1_MODE_CNTL, 0x10b2); // verified stock Adreno 825 TPL1_MODE_CNTL

        // 1x MSAA default
        self.emit_reg(gfx_reg::GRAS_SC_RAS_MSAA_CNTL, 0x0);
        self.emit_reg(gfx_reg::GRAS_SC_DEST_MSAA_CNTL, 0x4); // MSAA_DISABLE=1 for 1x
        self.emit_reg(gfx_reg::RB_RAS_MSAA_CNTL, 0x0);
        self.emit_reg(gfx_reg::RB_DEST_MSAA_CNTL, 0x4); // MSAA_DISABLE=1 for 1x
    }

    /// Program all window offset registers on A8XX (`RB`, `RB_RESOLVE`, `SP`, `TPL1`, `TPL1_A2D`).
    pub fn emit_window_offset(&mut self, x: u32, y: u32) {
        let xy = reg_xy(x, y);
        self.emit_reg(gfx_reg::RB_WINDOW_OFFSET, xy);
        self.emit_reg(gfx_reg::RB_RESOLVE_WINDOW_OFFSET, xy);
        self.emit_reg(gfx_reg::SP_WINDOW_OFFSET, xy);
        self.emit_reg(gfx_reg::TPL1_WINDOW_OFFSET, xy);
        self.emit_reg(gfx_reg::TPL1_A2D_WINDOW_OFFSET, xy);
    }

    /// Program A8XX bin size registers (`GRAS_SC_BIN_CNTL`, `RB_CNTL`, `RB_RESOLVE_CNTL_3`, `SP_BIN_SIZE`, `TPL1_BIN_SIZE`).
    pub fn emit_bin_size(&mut self, bin_w: u32, bin_h: u32, render_mode: u32) {
        let cntl = a8xx_bin_cntl(bin_w, bin_h, render_mode);
        let bsz = a8xx_bin_size(bin_w, bin_h);
        self.emit_reg(gfx_reg::GRAS_SC_BIN_CNTL, cntl);
        self.emit_reg(gfx_reg::RB_CNTL, cntl);
        self.emit_reg(gfx_reg::RB_RESOLVE_CNTL_3, bsz);
        self.emit_reg(gfx_reg::SP_BIN_SIZE, bsz);
        self.emit_reg(gfx_reg::TPL1_BIN_SIZE, bsz);
    }

    /// Program window scissor, screen scissor 0, viewport scissor 0, and viewport 0 for `(0, 0, w, h)`.
    pub fn emit_viewport_and_scissors(
        &mut self,
        win_x1: u32,
        win_y1: u32,
        win_x2: u32,
        win_y2: u32,
        vp_w: f32,
        vp_h: f32,
    ) {
        self.emit_viewport_and_scissors_dyn(
            win_x1,
            win_y1,
            win_x2,
            win_y2,
            GfxViewport {
                x: 0.0,
                y: 0.0,
                width: vp_w,
                height: vp_h,
                min_depth: 0.0,
                max_depth: 1.0,
            },
            None,
        );
    }

    /// Program window scissor, screen scissor 0, viewport scissor 0 (intersected with dynamic `scissor`),
    /// and dynamic `viewport` 0.
    pub fn emit_viewport_and_scissors_dyn(
        &mut self,
        win_x1: u32,
        win_y1: u32,
        win_x2: u32,
        win_y2: u32,
        vp: GfxViewport,
        scissor: Option<GfxScissor>,
    ) {
        // Window scissor (tile or full framebuffer)
        self.emit_pkt4(gfx_reg::GRAS_SC_WINDOW_SCISSOR_TL, 2);
        self.emit(reg_xy(win_x1, win_y1));
        self.emit(reg_xy(win_x2, win_y2));

        // Screen scissor 0
        self.emit_pkt4(gfx_reg::GRAS_SC_SCREEN_SCISSOR_TL_0, 2);
        self.emit(scissor_xy(win_x1, win_y1));
        self.emit(scissor_xy(win_x2, win_y2));

        // Viewport scissor 0 (intersect dynamic scissor with current tile/window if provided)
        let (sx1, sy1, sx2, sy2) = if let Some(sc) = scissor {
            let rx1 = sc.x.max(win_x1);
            let ry1 = sc.y.max(win_y1);
            let rx2 = sc.x.saturating_add(sc.width).saturating_sub(1).min(win_x2);
            let ry2 = sc.y.saturating_add(sc.height).saturating_sub(1).min(win_y2);
            if sc.width == 0 || sc.height == 0 || rx1 > rx2 || ry1 > ry2 {
                (win_x1, win_y1, win_x1, win_y1)
            } else {
                (rx1, ry1, rx2, ry2)
            }
        } else {
            (win_x1, win_y1, win_x2, win_y2)
        };
        self.emit_pkt4(gfx_reg::GRAS_SC_VIEWPORT_SCISSOR_TL_0, 2);
        self.emit(scissor_xy(sx1, sy1));
        self.emit(scissor_xy(sx2, sy2));

        // Viewport 0: Vulkan clip space [-1, 1] x [-1, 1] x [0, 1] -> [vp.x, vp.x+vp.width] x [vp.y, vp.y+vp.height]
        let xscale = vp.width * 0.5;
        let xoffset = vp.x + vp.width * 0.5;
        let yscale = vp.height * 0.5;
        let yoffset = vp.y + vp.height * 0.5;
        let zscale = vp.max_depth - vp.min_depth;
        let zoffset = vp.min_depth;
        self.emit_pkt4(gfx_reg::GRAS_CL_VIEWPORT_0_XOFFSET, 6);
        self.emit(xoffset.to_bits());
        self.emit(xscale.to_bits());
        self.emit(yoffset.to_bits());
        self.emit(yscale.to_bits());
        self.emit(zoffset.to_bits());
        self.emit(zscale.to_bits());

        // Z-clamp [min, max]
        let zmin = vp.min_depth.min(vp.max_depth);
        let zmax = vp.min_depth.max(vp.max_depth);
        self.emit_pkt4(gfx_reg::GRAS_CL_VIEWPORT_ZCLAMP_MIN_0, 2);
        self.emit(zmin.to_bits());
        self.emit(zmax.to_bits());
        self.emit_reg(gfx_reg::RB_VIEWPORT_ZCLAMP_MIN_0, zmin.to_bits());
        self.emit_reg(gfx_reg::RB_VIEWPORT_ZCLAMP_MAX_0, zmax.to_bits());

        // Clip / rasterizer control: Z_CLAMP_ENABLE(bit5) | ZERO_GB_SCALE_Z(bit6) | VP_CLIP_CODE_IGNORE(bit7) = 0xe0
        self.emit_reg(gfx_reg::GRAS_CL_CNTL, (1 << 5) | (1 << 6) | (1 << 7));
        self.emit_reg(gfx_reg::GRAS_SU_CNTL, 0x0); // no culling
        self.emit_reg(gfx_reg::GRAS_SU_STEREO_CNTL, 0x0);
        self.emit_reg(gfx_reg::GRAS_RAST_CNTL, fmt::POLY_TRIANGLES);
        self.emit_reg(gfx_reg::VPC_RAST_CNTL, fmt::POLY_TRIANGLES);
        self.emit_reg(gfx_reg::VPC_PS_RAST_CNTL, fmt::POLY_TRIANGLES);
        self.emit_reg(gfx_reg::PC_DGEN_RAST_CNTL, fmt::POLY_TRIANGLES);
    }

    /// Upload direct Vertex Shader constants (`c[dst_vec4_off..]`) via `CP_LOAD_STATE6_GEOM` (`0x32`).
    pub fn emit_vs_consts_direct(&mut self, dst_vec4_off: u32, dwords: &[u32]) {
        if dwords.is_empty() {
            return;
        }
        let num_vec4 = ((dwords.len() + 3) / 4) as u32;
        let total_dwords = (num_vec4 as usize) * 4;
        self.emit_pkt7(pm4_op::CP_LOAD_STATE6_GEOM, (3 + total_dwords) as u32);
        self.emit(load_state6::hdr0(
            dst_vec4_off,
            load_state6::ST6_CONSTANTS,
            load_state6::SS6_DIRECT,
            load_state6::SB6_VS_SHADER,
            num_vec4,
        ));
        self.emit(0);
        self.emit(0);
        for &w in dwords {
            self.emit(w);
        }
        for _ in dwords.len()..total_dwords {
            self.emit(0);
        }
    }

    /// Upload direct Fragment Shader constants (`c[dst_vec4_off..]`) via `CP_LOAD_STATE6_FRAG` (`0x34`).
    pub fn emit_fs_consts_direct(&mut self, dst_vec4_off: u32, dwords: &[u32]) {
        if dwords.is_empty() {
            return;
        }
        let num_vec4 = ((dwords.len() + 3) / 4) as u32;
        let total_dwords = (num_vec4 as usize) * 4;
        self.emit_pkt7(pm4_op::CP_LOAD_STATE6_FRAG, (3 + total_dwords) as u32);
        self.emit(load_state6::hdr0(
            dst_vec4_off,
            load_state6::ST6_CONSTANTS,
            load_state6::SS6_DIRECT,
            load_state6::SB6_FS_SHADER,
            num_vec4,
        ));
        self.emit(0);
        self.emit(0);
        for &w in dwords {
            self.emit(w);
        }
        for _ in dwords.len()..total_dwords {
            self.emit(0);
        }
    }

    /// Program MRT0..MRT7 color attachments (0 = depth-only, 1..=8 = Multi-MRT, Linear or UBWC 5.0).
    /// Mirrors Qualcomm `vulkan.adreno.so` (`0x3ade80..0x3ae04c`, `0x3af040..0x3af118`, `0x3b17c4`).
    pub fn emit_mrt_state(&mut self, rts: &[GfxRenderTarget], gmem_offset: u32) {
        let num_mrts = rts.len().min(8);
        let mut srgb_mask = 0u32;
        for (idx, rt) in rts.iter().take(num_mrts).enumerate() {
            let i = idx as u32;
            debug_assert_eq!(rt.pitch_bytes % 64, 0, "A8XX RB_MRT pitch must be 64B-aligned");
            let hw_fmt = if rt.hw_fmt != 0 { rt.hw_fmt } else { fmt::FMT6_8_8_8_8_UNORM };
            let pitch_shr6 = (rt.pitch_bytes >> 6) & 0xffff;
            let (tile_mode, ubwc_en, pixel_base) = match rt.ubwc {
                Some(u) => (fmt::TILE6_3, true, rt.gpuaddr + u.meta_size),
                None => (fmt::TILE6_LINEAR, false, rt.gpuaddr),
            };
            self.emit_pkt4(gfx_reg::RB_MRT_0_CONTROL + i * 8, 8);
            self.emit(rb_mrt_control(0xf)); // RGBA write mask, blend off
            self.emit(0x0); // blend control
            self.emit(rb_mrt_buf_info(hw_fmt, tile_mode, ubwc_en, rt.swap));
            self.emit(pitch_shr6);
            self.emit(0); // ARRAY_PITCH = 0 (matches Qualcomm 0x3af0d0 stp w3, wzr)
            self.emit(pixel_base as u32);
            self.emit(((pixel_base >> 32) as u32) & 0x1ffff);
            self.emit(if idx == 0 { gmem_offset & !0xfff } else { 0 });

            if let Some(u) = rt.ubwc {
                self.emit_pkt4(gfx_reg::RB_COLOR_FLAG_BUFFER_0_BASE_LO + i * 3, 3);
                self.emit(rt.gpuaddr as u32);
                self.emit((rt.gpuaddr >> 32) as u32);
                self.emit(rb_flag_buffer_pitch(u.ubwc_pitch, u.ubwc_layer_size));
            }

            self.emit_reg(gfx_reg::SP_MRT_BLEND_CNTL_0 + i, sp_mrt_blend_cntl(0xf));
            self.emit_reg(gfx_reg::SP_PS_MRT_0 + i, hw_fmt);
            if rt.srgb {
                srgb_mask |= 1u32 << i;
            }
        }
        for i in (num_mrts as u32)..8u32 {
            self.emit_reg(gfx_reg::RB_MRT_0_CONTROL + i * 8, 0);
            self.emit_reg(gfx_reg::SP_MRT_BLEND_CNTL_0 + i, 0);
            self.emit_reg(gfx_reg::SP_PS_MRT_0 + i, 0);
        }

        let output_mask: u32 = match num_mrts {
            0 => 0,
            8 => 0xffff_ffff,
            n => (1u32 << (n * 4)) - 1,
        };
        self.emit_reg(gfx_reg::SP_BLEND_CNTL, 1 << 8); // INDEPENDENT_BLEND_EN
        self.emit_reg(gfx_reg::SP_SRGB_CNTL, srgb_mask);
        self.emit_reg(gfx_reg::RB_BLEND_CNTL, 0xffff_0100); // SAMPLE_MASK=0xffff, INDEPENDENT_BLEND=1
        self.emit_reg(gfx_reg::RB_PS_INPUT_CNTL, 0x0);
        self.emit_reg(gfx_reg::RB_PS_OUTPUT_CNTL, 0x0);
        self.emit_reg(gfx_reg::RB_PS_MRT_CNTL, num_mrts as u32);
        self.emit_reg(gfx_reg::RB_PS_OUTPUT_MASK, output_mask);
        self.emit_reg(gfx_reg::RB_SRGB_CNTL, srgb_mask);
        self.emit_reg(gfx_reg::RB_PS_SAMPLEFREQ_CNTL, 0x0);
    }

    /// Program MRT0 color attachment (Linear or UBWC 5.0 sysmem, optional GMEM offset).
    pub fn emit_mrt0_state(&mut self, rt: &GfxRenderTarget, gmem_offset: u32) {
        self.emit_mrt_state(core::slice::from_ref(rt), gmem_offset);
    }

    /// Emit A8XX `BLIT_EVENT_CLEAR` (`CP_EVENT_WRITE7(CCU_RESOLVE)`) for rect `(x1,y1)..=(x2,y2)`.
    /// Works in both Sysmem (`RB_CLEAR_TARGET=0`) and GMEM (`RB_CLEAR_TARGET=1`), Linear and UBWC 5.0!
    pub fn emit_blit_event_clear(
        &mut self,
        rt: &GfxRenderTarget,
        x1: u32,
        y1: u32,
        x2: u32,
        y2: u32,
        rgba8: [u8; 4],
        gmem_offset: u32,
    ) {
        let hw_fmt = if rt.hw_fmt != 0 { rt.hw_fmt } else { fmt::FMT6_8_8_8_8_UNORM };
        fn f32_to_f16(v: f32) -> u32 {
            let bits = v.to_bits();
            let sign = (bits >> 16) & 0x8000;
            let exp = ((bits >> 23) & 0xff) as i32 - 127 + 15;
            let mant = bits & 0x7fffff;
            if exp <= 0 {
                sign
            } else if exp >= 31 {
                sign | 0x7c00
            } else {
                sign | ((exp as u32) << 10) | (mant >> 13)
            }
        }
        fn f32_to_ufloat(v: f32, mant_bits: u32) -> u32 {
            if v <= 0.0 || v.is_nan() { return 0; }
            let bits = v.to_bits();
            let exp = ((bits >> 23) & 0xff) as i32 - 127 + 15;
            let mant = bits & 0x7fffff;
            if exp <= 0 {
                0
            } else if exp >= 31 {
                (31u32 << mant_bits) - 1
            } else {
                ((exp as u32) << mant_bits) | (mant >> (23 - mant_bits))
            }
        }
        let rf = rgba8[0] as f32 / 255.0;
        let gf = rgba8[1] as f32 / 255.0;
        let bf = rgba8[2] as f32 / 255.0;
        let af = rgba8[3] as f32 / 255.0;
        let [dw0, dw1, dw2, dw3] = match hw_fmt {
            fmt::FMT6_8_UNORM => [rgba8[0] as u32, 0, 0, 0],
            fmt::FMT6_8_8_UNORM => [(rgba8[0] as u32) | ((rgba8[1] as u32) << 8), 0, 0, 0],
            fmt::FMT6_10_10_10_2_UNORM => {
                let r10 = (rf * 1023.0 + 0.5) as u32 & 0x3ff;
                let g10 = (gf * 1023.0 + 0.5) as u32 & 0x3ff;
                let b10 = (bf * 1023.0 + 0.5) as u32 & 0x3ff;
                let a2 = (af * 3.0 + 0.5) as u32 & 0x3;
                [r10 | (g10 << 10) | (b10 << 20) | (a2 << 30), 0, 0, 0]
            }
            fmt::FMT6_11_11_10_FLOAT => {
                let r11 = f32_to_ufloat(rf, 6);
                let g11 = f32_to_ufloat(gf, 6);
                let b10 = f32_to_ufloat(bf, 5);
                [r11 | (g11 << 11) | (b10 << 22), 0, 0, 0]
            }
            fmt::FMT6_16_FLOAT => [f32_to_f16(rf), 0, 0, 0],
            fmt::FMT6_16_16_FLOAT => [f32_to_f16(rf) | (f32_to_f16(gf) << 16), 0, 0, 0],
            fmt::FMT6_16_16_16_16_FLOAT => [
                f32_to_f16(rf) | (f32_to_f16(gf) << 16),
                f32_to_f16(bf) | (f32_to_f16(af) << 16),
                0,
                0,
            ],
            fmt::FMT6_32_FLOAT => [rf.to_bits(), 0, 0, 0],
            fmt::FMT6_32_32_FLOAT => [rf.to_bits(), gf.to_bits(), 0, 0],
            fmt::FMT6_32_32_32_FLOAT => [rf.to_bits(), gf.to_bits(), bf.to_bits(), 0],
            fmt::FMT6_32_32_32_32_FLOAT => [rf.to_bits(), gf.to_bits(), bf.to_bits(), af.to_bits()],
            _ => [
                (rgba8[0] as u32)
                    | ((rgba8[1] as u32) << 8)
                    | ((rgba8[2] as u32) << 16)
                    | ((rgba8[3] as u32) << 24),
                0,
                0,
                0,
            ],
        };
        self.emit_pkt4(gfx_reg::RB_RESOLVE_CLEAR_COLOR_DW0, 4);
        self.emit(dw0);
        self.emit(dw1);
        self.emit(dw2);
        self.emit(dw3);

        self.emit_reg(gfx_reg::RB_RESOLVE_CNTL_0, 0x0);
        self.emit_pkt4(gfx_reg::RB_RESOLVE_CNTL_1, 2);
        self.emit(reg_xy(x1, y1));
        self.emit(reg_xy(x2, y2));

        self.emit_reg(gfx_reg::RB_RESOLVE_GMEM_BUFFER_INFO, 0x0); // 1x MSAA
        self.emit_reg(gfx_reg::RB_RESOLVE_GMEM_BUFFER_BASE, gmem_offset & !0xfff);
        self.emit_reg(gfx_reg::RB_RESOLVE_GMEM_BUFFER_CNTL, 0x0);

        let pitch_shr6 = (rt.pitch_bytes >> 6) & 0xffff;
        let aligned_h = ((rt.height + 15) & !15) as u64;
        let array_pitch_shr6 = (((rt.pitch_bytes as u64) * aligned_h) >> 6) as u32;
        let (tile_mode, ubwc_en, pixel_base) = match rt.ubwc {
            Some(u) => (fmt::TILE6_3, true, rt.gpuaddr + u.meta_size),
            None => (fmt::TILE6_LINEAR, false, rt.gpuaddr),
        };
        self.emit_pkt4(gfx_reg::RB_RESOLVE_SYSTEM_BUFFER_INFO, 5);
        self.emit(rb_resolve_system_buf_info(
            hw_fmt,
            tile_mode,
            ubwc_en,
            rt.swap,
        ));
        self.emit(pixel_base as u32);
        self.emit((pixel_base >> 32) as u32);
        self.emit(pitch_shr6);
        self.emit(array_pitch_shr6);

        if let Some(u) = rt.ubwc {
            self.emit_pkt4(gfx_reg::RB_RESOLVE_SYSTEM_FLAG_BUFFER_BASE_LO, 3);
            self.emit(rt.gpuaddr as u32);
            self.emit((rt.gpuaddr >> 32) as u32);
            self.emit(rb_flag_buffer_pitch(u.ubwc_pitch, u.ubwc_layer_size));
        }

        // RB_RESOLVE_OPERATION: TYPE=BLIT_EVENT_CLEAR(2) | CLEAR_MASK(0xf << 4) | BUFFER_ID(0 << 12) = 0xf2
        self.emit_reg(gfx_reg::RB_RESOLVE_OPERATION, fmt::BLIT_EVENT_CLEAR | (0xf << 4));
        self.emit_event_write7(gpu_event::CCU_RESOLVE);
    }

    /// Emit A8XX `BLIT_EVENT_STORE` (GMEM -> Sysmem resolve, Linear or UBWC 5.0) for tile `(x1,y1)..=(x2,y2)`.
    pub fn emit_gmem_resolve_store(
        &mut self,
        rt: &GfxRenderTarget,
        x1: u32,
        y1: u32,
        x2: u32,
        y2: u32,
        gmem_offset: u32,
    ) {
        self.emit_reg(gfx_reg::RB_RESOLVE_CNTL_0, 0x0);
        self.emit_pkt4(gfx_reg::RB_RESOLVE_CNTL_1, 2);
        self.emit(reg_xy(x1, y1));
        self.emit(reg_xy(x2, y2));

        self.emit_reg(gfx_reg::RB_RESOLVE_GMEM_BUFFER_INFO, 0x0);
        self.emit_reg(gfx_reg::RB_RESOLVE_GMEM_BUFFER_BASE, gmem_offset & !0xfff);
        self.emit_reg(gfx_reg::RB_RESOLVE_GMEM_BUFFER_CNTL, 0x0);

        let hw_fmt = if rt.hw_fmt != 0 { rt.hw_fmt } else { fmt::FMT6_8_8_8_8_UNORM };
        let pitch_shr6 = (rt.pitch_bytes >> 6) & 0xffff;
        let aligned_h = ((rt.height + 15) & !15) as u64;
        let array_pitch_shr6 = (((rt.pitch_bytes as u64) * aligned_h) >> 6) as u32;
        let (tile_mode, ubwc_en, pixel_base) = match rt.ubwc {
            Some(u) => (fmt::TILE6_3, true, rt.gpuaddr + u.meta_size),
            None => (fmt::TILE6_LINEAR, false, rt.gpuaddr),
        };
        self.emit_pkt4(gfx_reg::RB_RESOLVE_SYSTEM_BUFFER_INFO, 5);
        self.emit(rb_resolve_system_buf_info(
            hw_fmt,
            tile_mode,
            ubwc_en,
            rt.swap,
        ));
        self.emit(pixel_base as u32);
        self.emit((pixel_base >> 32) as u32);
        self.emit(pitch_shr6);
        self.emit(array_pitch_shr6);

        if let Some(u) = rt.ubwc {
            self.emit_pkt4(gfx_reg::RB_RESOLVE_SYSTEM_FLAG_BUFFER_BASE_LO, 3);
            self.emit(rt.gpuaddr as u32);
            self.emit((rt.gpuaddr >> 32) as u32);
            self.emit(rb_flag_buffer_pitch(u.ubwc_pitch, u.ubwc_layer_size));
        }

        // RB_RESOLVE_OPERATION: TYPE=BLIT_EVENT_STORE(0) | BUFFER_ID(0)
        self.emit_reg(gfx_reg::RB_RESOLVE_OPERATION, fmt::BLIT_EVENT_STORE);
        self.emit_event_write7(gpu_event::CCU_RESOLVE);
    }

    /// Program A8XX VS + FS shader stages, VPC/PC/SP linkage, and zero-VBO VFD (`gl_VertexIndex`).
    pub fn emit_gfx_pipeline(&mut self, p: &GfxPipelineState) {
        let var_scalars = p.num_varyings_scalar.min(28);
        let has_var = var_scalars > 0;
        let var_slots = if has_var { ((var_scalars + 3) / 4).max(1).min(7) } else { 0 };
        let pos_loc = var_slots * 4;
        let stride_in_vpc = pos_loc + 4;
        let out_cnt = var_slots + 1;

        // --- VFD (zero-VBO, gl_VertexIndex sideband) + A8XX mandatory PC_VS_INPUT_CNTL ---
        self.emit_reg(gfx_reg::VFD_CNTL_0, vfd_cntl_0(0, 0));
        self.emit_reg(gfx_reg::VFD_CNTL_1, vfd_cntl_1(p.vs_vertex_id_regid, REGID_UNUSED));
        self.emit_reg(gfx_reg::VFD_CNTL_2, REGID_UNUSED | (REGID_UNUSED << 8));
        self.emit_reg(gfx_reg::VFD_CNTL_3, REGID_UNUSED | (REGID_UNUSED << 8) | (REGID_UNUSED << 16) | (REGID_UNUSED << 24));
        self.emit_reg(gfx_reg::VFD_CNTL_4, REGID_UNUSED);
        self.emit_reg(gfx_reg::VFD_CNTL_5, REGID_UNUSED | (REGID_UNUSED << 8));
        self.emit_reg(gfx_reg::VFD_CNTL_6, 0x0);
        let sb_cnt = if p.vs_vertex_id_regid != REGID_UNUSED { 1 } else { 0 };
        self.emit_reg(gfx_reg::PC_VS_INPUT_CNTL, pc_vs_input_cntl(0, sb_cnt));

        // --- Disable unused HS / DS / GS stages ---
        self.emit_reg(gfx_reg::SP_HS_CONFIG, 0x0);
        self.emit_reg(gfx_reg::SP_HS_CONST_CONFIG, 0x0);
        self.emit_reg(gfx_reg::SP_DS_CONFIG, 0x0);
        self.emit_reg(gfx_reg::SP_DS_CONST_CONFIG, 0x0);
        self.emit_reg(gfx_reg::SP_GS_CONFIG, 0x0);
        self.emit_reg(gfx_reg::SP_GS_CONST_CONFIG, 0x0);

        // --- VS Program & Outputs ---
        let vs_blocks = p.vs_instr_blocks_128b.max(1);
        self.emit_reg(
            gfx_reg::SP_VS_CNTL_0,
            sp_vs_cntl_0(p.vs_full_regs, p.vs_half_regs, 32, true),
        );
        self.emit_reg(gfx_reg::SP_VS_CONFIG, sp_cs_config(true) | 0x0f);
        self.emit_reg(
            gfx_reg::SP_VS_CONST_CONFIG,
            sp_cs_const_config(p.vs_constlen_vec4.max(32), true),
        );
        self.emit_reg(gfx_reg::SP_VS_INSTR_SIZE, vs_blocks);
        self.emit_reg(gfx_reg::SP_VS_VGS_CNTL, 0x0);
        self.emit_pkt4(gfx_reg::SP_VS_PROGRAM_COUNTER_OFFSET, 7);
        self.emit(0); // PC offset
        self.emit_qw(p.vs_iova);
        self.emit(0); // PVT_MEM_PARAM
        self.emit_qw(0); // PVT_MEM_BASE
        self.emit(0); // PVT_MEM_SIZE
        self.emit_reg(gfx_reg::SP_VS_PVT_MEM_STACK_OFFSET, 0);

        self.emit_reg(gfx_reg::SP_VS_OUTPUT_CNTL, out_cnt);
        let mut out_regs = [(0u32, 0u32); 8];
        let mut vpc_locs = [0u32; 8];
        for s in 0..(var_slots as usize) {
            out_regs[s] = (p.vs_out_color_regid + (s as u32) * 4, 0xf);
            vpc_locs[s] = (s as u32) * 4;
        }
        out_regs[var_slots as usize] = (p.vs_pos_regid, 0xf);
        vpc_locs[var_slots as usize] = pos_loc;

        let num_out_pairs = ((out_cnt + 1) / 2) as usize;
        for i in 0..num_out_pairs {
            let (r0, m0) = out_regs[i * 2];
            let (r1, m1) = out_regs[i * 2 + 1];
            self.emit_reg(
                gfx_reg::SP_VS_OUTPUT_REG_0 + i as u32,
                sp_vs_output_reg_pair(r0, m0, r1, m1),
            );
        }
        let num_vpc_regs = ((out_cnt + 3) / 4) as usize;
        for i in 0..num_vpc_regs {
            self.emit_reg(
                gfx_reg::SP_VS_VPC_DEST_REG_0 + i as u32,
                sp_vs_vpc_dest_reg(
                    vpc_locs[i * 4],
                    vpc_locs[i * 4 + 1],
                    vpc_locs[i * 4 + 2],
                    vpc_locs[i * 4 + 3],
                ),
            );
        }

        // --- VPC / PC / GRAS VS Linkage (A8XX offsets) ---
        self.emit_reg(gfx_reg::VPC_VS_CNTL, vpc_vs_cntl(stride_in_vpc, pos_loc));
        self.emit_reg(gfx_reg::VPC_VS_CLIP_CULL_CNTL, 0x00ff_ff00);
        self.emit_reg(gfx_reg::VPC_VS_SIV_CNTL, 0x00ff_ffff);
        self.emit_reg(gfx_reg::GRAS_CL_VS_CLIP_CULL_DISTANCE, 0x0);
        self.emit_reg(gfx_reg::PC_VS_CNTL, stride_in_vpc);

        // --- FS / PS Program & Varying Linkage (A8XX offsets) ---
        self.emit_reg(
            gfx_reg::SP_PS_CNTL_0,
            sp_ps_cntl_0(
                p.fs_full_regs,
                p.fs_half_regs,
                32,
                ThreadSize::Thread64,
                has_var,
                true,
            ),
        );
        self.emit_reg(gfx_reg::RB_PS_CNTL, 0x0); // A8XX new
        let has_frag_coord = p.fs_frag_coord_regid != REGID_UNUSED;
        let has_face = p.fs_face_regid != REGID_UNUSED;
        // SP_PS_CNTL_1: SYSVAL_REGS_COUNT = exact sum of preloaded FS sysval scalar regs
        // (2 for ij_persp_pixel, 4 for xy+zw frag_coord, 1 for face)
        // | DEFER_WAVE_ALLOC_DIS(1<<8) | EVICT_BUF_MODE(1<<9)
        let mut sysval_cnt = 0u32;
        if has_var {
            sysval_cnt += 2;
        }
        if has_frag_coord {
            sysval_cnt += 4;
        }
        if has_face {
            sysval_cnt += 1;
        }
        let ps_cntl_1 = (sysval_cnt & 0xff) | (1 << 8) | (1 << 9);
        self.emit_reg(gfx_reg::SP_PS_CNTL_1, ps_cntl_1);
        self.emit_reg(gfx_reg::SP_PS_CONFIG, sp_cs_config(true) | 0x0f);
        self.emit_reg(
            gfx_reg::SP_PS_CONST_CONFIG,
            sp_cs_const_config(p.fs_constlen_vec4.max(32), true),
        );
        let fs_blocks = p.fs_instr_blocks_128b.max(1);
        self.emit_reg(gfx_reg::SP_PS_INSTR_SIZE, fs_blocks);
        self.emit_reg(gfx_reg::SP_PS_VGS_CNTL, 0x0);
        self.emit_pkt4(gfx_reg::SP_PS_PROGRAM_COUNTER_OFFSET, 7);
        self.emit(0); // PC offset
        self.emit_qw(p.fs_iova);
        self.emit(0); // PVT_MEM_PARAM
        self.emit_qw(0); // PVT_MEM_BASE
        self.emit(0); // PVT_MEM_SIZE
        self.emit_reg(gfx_reg::SP_PS_PVT_MEM_STACK_OFFSET, 0);
        self.emit_reg(gfx_reg::PC_PS_CNTL, 0x0);

        if p.fs_has_color_out {
            self.emit_reg(gfx_reg::SP_PS_OUTPUT_MASK, 0xf);
            self.emit_reg(gfx_reg::SP_PS_MRT_CNTL, 1);
            self.emit_reg(gfx_reg::SP_PS_OUTPUT_REG_0, p.fs_out_color_regid & 0xff);
        } else {
            self.emit_reg(gfx_reg::SP_PS_OUTPUT_MASK, 0x0);
            self.emit_reg(gfx_reg::SP_PS_MRT_CNTL, 0);
            self.emit_reg(gfx_reg::SP_PS_OUTPUT_REG_0, 0x0);
        }
        let ps_out_cntl = if p.fs_frag_depth_regid != a825_hw::REGID_UNUSED {
            ((p.fs_frag_depth_regid & 0xff) << 8)
                | (a825_hw::REGID_UNUSED << 16)
                | (a825_hw::REGID_UNUSED << 24)
        } else {
            sp_ps_output_cntl_color_only()
        };
        let rb_ps_out_cntl = if p.fs_frag_depth_regid != a825_hw::REGID_UNUSED {
            0x2 // FRAG_WRITES_Z
        } else {
            0x0
        };
        self.emit_reg(gfx_reg::SP_PS_OUTPUT_CNTL, ps_out_cntl);
        self.emit_reg(gfx_reg::RB_PS_OUTPUT_CNTL, rb_ps_out_cntl);
        self.emit_reg(gfx_reg::SP_PS_OUTPUT_CONST_CNTL, 0x0);
        self.emit_reg(gfx_reg::SP_PS_OUTPUT_CONST_MASK, 0x0);
        // SP_PS_INITIAL_TEX_LOAD_CNTL: COUNT=0, CONSTSLOTID=0x1ff, CONSTSLOTID4COORD=0x1ff,
        // IJ_WRITE_DISABLE whenever ij_persp_pixel is not valid (!has_var).
        let ij_dis = if has_var { 0u32 } else { 1u32 << 3 };
        self.emit_reg(
            gfx_reg::SP_PS_INITIAL_TEX_LOAD_CNTL,
            (0x1ff << 6) | (0x1ff << 16) | ij_dis,
        );

        // Wave / param limit / prog IDs (A8XX mirrors SP_LB_PARAM_LIMIT -> RB_LB_PARAM_LIMIT)
        self.emit_reg(gfx_reg::SP_PS_WAVE_CNTL, (has_var as u32) << 1);
        self.emit_reg(gfx_reg::SP_LB_PARAM_LIMIT, 0x7); // prim_alloc_threshold = 7
        self.emit_reg(gfx_reg::RB_LB_PARAM_LIMIT, 0x7); // A8XX new
        self.emit_pkt4(gfx_reg::SP_REG_PROG_ID_0, 4);
        self.emit(if has_face {
            sp_reg_prog_id_0_face(p.fs_face_regid)
        } else {
            sp_reg_prog_id_0_unused()
        });
        self.emit(if has_var {
            sp_reg_prog_id_1_persp(p.fs_ij_persp_regid)
        } else {
            sp_reg_prog_id_0_unused()
        });
        self.emit(if has_frag_coord {
            sp_reg_prog_id_2_fragcoord(p.fs_frag_coord_regid, p.fs_frag_coord_regid + 2)
        } else {
            sp_reg_prog_id_2_unused()
        });
        self.emit(sp_reg_prog_id_3_unused());

        // VPC varying interpolation & LM transfer masks
        self.emit_reg(gfx_reg::VPC_PS_CNTL, vpc_ps_cntl(var_scalars, has_var));
        self.emit_pkt4(gfx_reg::VPC_VARYING_INTERP_MODE_0, 8);
        for r in 0..8u32 {
            let mut w = 0u32;
            for k in 0..16u32 {
                let s = r * 16 + k;
                if s < 32 && (p.fs_flat_mask & (1u32 << s)) != 0 {
                    w |= 1u32 << (k * 2); // INTERP_FLAT = 1
                }
            }
            self.emit(w);
        }
        self.emit_pkt4(gfx_reg::VPC_VARYING_REPLACE_MODE_0, 8);
        for _ in 0..8 {
            self.emit(0x0); // all PS_REPL_NONE
        }
        let lm_disable_0 = if has_var {
            if var_scalars >= 32 {
                0
            } else {
                !((1u32 << var_scalars) - 1)
            }
        } else {
            0xffff_ffff
        };
        self.emit_pkt4(gfx_reg::VPC_VARYING_LM_TRANSFER_CNTL_0, 4);
        self.emit(lm_disable_0);
        self.emit(0xffff_ffff);
        self.emit(0xffff_ffff);
        self.emit(0xffff_ffff);

        // RB / GRAS interpolation control (IJ_PERSP_PIXEL=bit0, COORD_MASK=bits[9:6], INTERP_EN=bit10)
        // INTERP_EN (0x400) on RB_INTERP_CNTL MUST match enable_varyings (has_var ONLY, not has_frag_coord!).
        let interp_mask = (has_var as u32) | (if has_frag_coord { 0xf << 6 } else { 0 });
        self.emit_reg(
            gfx_reg::RB_INTERP_CNTL,
            interp_mask | if has_var { 0x400 } else { 0 },
        );
        self.emit_reg(gfx_reg::GRAS_CL_INTERP_CNTL, interp_mask);
        self.emit_reg(gfx_reg::RB_PS_INPUT_CNTL, if has_face { 1 << 2 } else { 0 });
        self.emit_reg(gfx_reg::GRAS_LRZ_PS_INPUT_CNTL, 0x0);
    }

    /// Emit non-indexed `CP_DRAW_INDX_OFFSET` (`0x38`) for `DI_PT_TRILIST`.
    pub fn emit_draw_non_indexed(&mut self, draw: &GfxDrawCall, use_visibility: bool) {
        self.emit_reg(gfx_reg::VFD_INDEX_OFFSET, draw.first_vertex);
        self.emit_reg(gfx_reg::VFD_INSTANCE_START_OFFSET, draw.first_instance);
        self.emit_pkt7(gfx_pm4_op::CP_DRAW_INDX_OFFSET, 3);
        self.emit(draw_initiator(
            fmt::DI_PT_TRILIST,
            fmt::DI_SRC_SEL_AUTO_INDEX,
            use_visibility,
        ));
        self.emit(draw.instance_count);
        self.emit(draw.vertex_count);
    }

    /// Emit `CP_WAIT_FOR_ME` (`0x13`).
    pub fn emit_wait_for_me(&mut self) {
        self.emit_pkt7(pm4_op::CP_WAIT_FOR_ME, 0);
    }

    /// Emit an ordered A8XX memory barrier with CCU + UCHE clean/invalidate -> `WFI` -> `WFM`.
    pub fn emit_ordered_barrier(&mut self) {
        self.emit_event_write7(gpu_event::CCU_CLEAN_COLOR);
        self.emit_event_write7(gpu_event::CCU_CLEAN_DEPTH);
        self.emit_event_write7(gpu_event::CCU_INVALIDATE_COLOR);
        self.emit_event_write7(gpu_event::CCU_INVALIDATE_DEPTH);
        self.emit_event_write7(gpu_event::CACHE_CLEAN);
        self.emit_event_write7(gpu_event::CACHE_INVALIDATE);
        self.emit_wait_for_idle();
        self.emit_wait_for_me();
    }

    /// Program VFD vertex buffer bindings (`VFD_VERTEX_BUFFER[i]`), attribute decode instructions
    /// (`VFD_FETCH_INSTR[i]` + `VFD_DEST_CNTL[i]`), and mandatory A8XX `PC_VS_INPUT_CNTL` (`0x9b0c`).
    pub fn emit_vfd_vertex_input(
        &mut self,
        bindings: &[GfxVertexBinding],
        attrs: &[GfxVertexAttr],
        vertex_id_regid: u32,
        instance_id_regid: u32,
    ) {
        for b in bindings.iter().take(32) {
            let base_reg = gfx_reg::VFD_VERTEX_BUFFER_0_BASE_LO + b.binding * 4;
            self.emit_pkt4(base_reg, 4);
            self.emit_qw(b.base_iova);
            self.emit(b.size_bytes);
            self.emit(b.stride);
        }
        let n = attrs.len().min(32);
        for (i, a) in attrs.iter().take(32).enumerate() {
            let fetch_reg = gfx_reg::VFD_FETCH_INSTR_0 + (i as u32) * 2;
            // Mesa a6xx.xml VFD_FETCH_INSTR[i].INSTR (0xa090):
            // IDX[4:0] | OFFSET[16:5] | INSTANCED[17] | FORMAT[27:20] | SWAP[29:28] | UNK30[30] | FLOAT[31]
            let enc0 = (a.binding & 0x1f)
                | ((a.offset & 0xfff) << 5)
                | ((a.instanced as u32) << 17)
                | ((a.hw_fmt & 0xff) << 20)
                | ((a.swap & 0x3) << 28)
                | (1u32 << 30)
                | ((a.is_float as u32) << 31);
            self.emit_pkt4(fetch_reg, 2);
            self.emit(enc0);
            self.emit(a.step_rate.max(1));
            self.emit_reg(
                gfx_reg::VFD_DEST_CNTL_0 + (i as u32),
                vfd_dest_cntl(a.writemask, a.dst_regid),
            );
        }
        let sideband = (vertex_id_regid != REGID_UNUSED) as u32
            + (instance_id_regid != REGID_UNUSED) as u32;
        self.emit_reg(gfx_reg::VFD_CNTL_0, vfd_cntl_0(n as u32, n as u32));
        self.emit_reg(gfx_reg::VFD_CNTL_1, vfd_cntl_1(vertex_id_regid, instance_id_regid));
        self.emit_reg(gfx_reg::PC_VS_INPUT_CNTL, pc_vs_input_cntl(n as u32, sideband));
    }

    /// Emit indexed `CP_DRAW_INDX_OFFSET` (`0x38`) using DMA index buffer (`DI_SRC_SEL_DMA = 0`).
    pub fn emit_draw_indexed(&mut self, draw: &GfxIndexedDrawCall, use_visibility: bool) {
        self.emit_reg(gfx_reg::VFD_INDEX_OFFSET, draw.vertex_offset as u32);
        self.emit_reg(gfx_reg::VFD_INSTANCE_START_OFFSET, draw.first_instance);
        let idx_size_code = if draw.index_size_32bit {
            fmt::INDEX_SIZE_32_BIT
        } else {
            fmt::INDEX_SIZE_16_BIT
        };
        let byte_stride = if draw.index_size_32bit { 4u64 } else { 2u64 };
        let ib_va = draw.index_buffer_iova + (draw.first_index as u64) * byte_stride;
        // Initiator: prim_type | DI_SRC_SEL_DMA(0) | index_size[11:10] | use_vis[8]
        let init = draw_initiator(draw.prim_type, fmt::DI_SRC_SEL_DMA, use_visibility)
            | ((idx_size_code & 0x3) << 10);
        self.emit_pkt7(gfx_pm4_op::CP_DRAW_INDX_OFFSET, 7);
        self.emit(init);
        self.emit(draw.instance_count);
        self.emit(draw.index_count);
        self.emit(0); // INDX_BASE_OFFSET / reserved
        self.emit_qw(ib_va);
        self.emit(draw.max_indices.max(draw.index_count));
    }

    /// Emit `CP_DRAW_INDIRECT_MULTI` (`0x2a`), inserting `CP_WAIT_FOR_ME` before indirect-count ops.
    pub fn emit_draw_indirect_multi(&mut self, draw: &GfxIndirectDraw, use_visibility: bool) {
        if draw.count_iova.is_some() {
            self.emit_wait_for_me();
        }
        let is_indexed = draw.index_buffer_iova.is_some();
        let src_sel = if is_indexed {
            fmt::DI_SRC_SEL_DMA
        } else {
            fmt::DI_SRC_SEL_AUTO_INDEX
        };
        let mut init = draw_initiator(draw.prim_type, src_sel, use_visibility);
        if let Some((_, _, is_32)) = draw.index_buffer_iova {
            let sz = if is_32 { fmt::INDEX_SIZE_32_BIT } else { fmt::INDEX_SIZE_16_BIT };
            init |= (sz & 0x3) << 10;
        }
        let op_hdr = draw.opcode & 0xf;
        let payload_len = 5
            + if draw.index_buffer_iova.is_some() { 3 } else { 0 }
            + if draw.count_iova.is_some() { 2 } else { 0 };
        self.emit_pkt7(gfx_pm4_op::CP_DRAW_INDIRECT_MULTI, payload_len);
        self.emit(init);
        self.emit(op_hdr);
        self.emit(draw.draw_count);
        if let Some((ib_va, max_idx, _)) = draw.index_buffer_iova {
            self.emit_qw(ib_va);
            self.emit(max_idx);
        }
        self.emit_qw(draw.indirect_iova);
        if let Some(cnt_va) = draw.count_iova {
            self.emit_qw(cnt_va);
        }
        self.emit(draw.stride);
    }

    /// Program A8XX depth buffer target (`RB_DEPTH_BUFFER_*` + `GRAS_SU_DEPTH_BUFFER_INFO`).
    /// Per stock Adreno 825 `vulkan.adreno.so` (`0x3ad314`: `orr w10, w7, #0x60`,
    /// `0x3ad414`: `stp w12, wzr`), Gen8 RB depth targets MUST use `TILE6_3` (`0x60`) —
    /// `TILE6_LINEAR` (`0`) causes CCU 16x stride OOB read translation faults — and
    /// `0x8874` (`RB_DEPTH_BUFFER_ARRAY_PITCH`) is `0` for single-layer depth targets.
    pub fn emit_depth_target(&mut self, dt: &GfxDepthTarget, gmem_offset: u32) {
        let depth_fmt = match dt.hw_fmt {
            0x0b | 0x05 => 1u32, // FMT6_Z16_UNORM -> DEPTH6_16
            fmt::FMT6_Z24_UNORM_S8_UINT => 2u32, // DEPTH6_24_8
            fmt::FMT6_32_FLOAT => 4u32, // DEPTH6_32
            0..=4 => dt.hw_fmt,
            _ => 4u32, // default DEPTH6_32
        };
        let tile_mode = if dt.tile_mode == fmt::TILE6_LINEAR {
            fmt::TILE6_3
        } else {
            dt.tile_mode & 0x3
        };
        let gras_info = depth_fmt & 0x7;
        let rb_info = (depth_fmt & 0x7)
            | (tile_mode << 5)
            | ((dt.ubwc as u32) << 7);
        self.emit_reg(gfx_reg::GRAS_SU_DEPTH_BUFFER_INFO, gras_info);
        self.emit_pkt4(gfx_reg::RB_DEPTH_BUFFER_INFO, 6);
        self.emit(rb_info);
        self.emit((dt.pitch_bytes >> 6) & 0x3fff);
        self.emit(0);
        self.emit_qw(dt.gpuaddr & !0x3f);
        self.emit(gmem_offset & !0xfff);
        self.emit_reg(gfx_reg::RB_STENCIL_BUFFER_INFO, 0);
    }

    /// Program A8XX depth/stencil test state (`RB_DEPTH_CNTL`, `GRAS_SU_DEPTH_CNTL`, `RB_STENCIL_*`).
    pub fn emit_depth_stencil_state(&mut self, ds: &GfxDepthStencilState) {
        let depth_cntl = rb_depth_cntl(
            ds.depth_test_enable,
            ds.depth_write_enable,
            ds.depth_compare_op,
            false,
            ds.depth_bounds_test,
        );
        self.emit_reg(gfx_reg::RB_DEPTH_CNTL, depth_cntl);
        self.emit_reg(gfx_reg::GRAS_SU_DEPTH_CNTL, ds.depth_test_enable as u32);
        self.emit_reg(gfx_reg::GRAS_SU_STENCIL_CNTL, ds.stencil_test_enable as u32);
        self.emit_pkt4(gfx_reg::RB_DEPTH_BOUND_MIN, 2);
        self.emit(ds.min_depth_bounds.to_bits());
        self.emit(ds.max_depth_bounds.to_bits());
        let stencil_cntl = rb_stencil_cntl(
            ds.stencil_test_enable,
            ds.stencil_front_func,
            ds.stencil_front_fail,
            ds.stencil_front_pass,
            ds.stencil_front_depth_fail,
            ds.stencil_back_func,
            ds.stencil_back_fail,
            ds.stencil_back_pass,
            ds.stencil_back_depth_fail,
        );
        self.emit_reg(gfx_reg::RB_STENCIL_CNTL, stencil_cntl);
        self.emit_reg(
            gfx_reg::RB_STENCIL_REF_CNTL,
            (ds.stencil_ref as u32) | ((ds.stencil_back_ref as u32) << 8),
        );
        self.emit_reg(
            gfx_reg::RB_STENCIL_MASK,
            (ds.stencil_compare_mask as u32) | ((ds.stencil_back_compare_mask as u32) << 8),
        );
        self.emit_reg(
            gfx_reg::RB_STENCIL_WRITE_MASK,
            (ds.stencil_write_mask as u32) | ((ds.stencil_back_write_mask as u32) << 8),
        );
    }

    /// Program A8XX color blend state with mandatory `RB_MRT[n].CONTROL` <-> `SP_MRT_BLEND_CNTL[n]`
    /// and `RB_BLEND_CNTL` <-> `SP_BLEND_CNTL` mirroring (verified in stock `sub_307500`).
    pub fn emit_blend_state(&mut self, mrt_idx: u32, b: &GfxBlendState) {
        let n = mrt_idx.min(7);
        let rb_ctrl = rb_mrt_control_full(b.blend_enable, b.blend_enable, b.color_write_mask);
        let sp_ctrl = sp_mrt_blend_cntl_full(b.blend_enable, b.blend_enable, b.color_write_mask);
        let blend_ctrl = rb_mrt_blend_control(
            b.src_color_factor,
            b.color_blend_op,
            b.dst_color_factor,
            b.src_alpha_factor,
            b.alpha_blend_op,
            b.dst_alpha_factor,
        );
        self.emit_reg(gfx_reg::RB_MRT_0_CONTROL + n * 8, rb_ctrl);
        self.emit_reg(gfx_reg::RB_MRT_0_BLEND_CONTROL + n * 8, blend_ctrl);
        self.emit_reg(gfx_reg::SP_MRT_BLEND_CNTL_0 + n, sp_ctrl);
        self.emit_pkt4(gfx_reg::RB_BLEND_CONSTANT_RED_FP32, 4);
        for c in b.blend_constants {
            self.emit(c.to_bits());
        }
        let mask = if b.blend_enable { 1u32 << n } else { 0 };
        let rb_bc = rb_blend_cntl(mask, false, false, false, 0xffff) | (1 << 8); // INDEPENDENT_BLEND=1
        let sp_bc = (mask & 0xff) | (1 << 8); // SP_BLEND_CNTL has no SAMPLE_MASK in [31:16]
        self.emit_reg(gfx_reg::RB_BLEND_CNTL, rb_bc);
        self.emit_reg(gfx_reg::SP_BLEND_CNTL, sp_bc);
    }

    /// Program A8XX rasterizer cull / front-face state (`GRAS_SU_CNTL`).
    pub fn emit_raster_state(&mut self, r: &GfxRasterState) {
        self.emit_reg(
            gfx_reg::GRAS_SU_CNTL,
            gras_su_cntl(r.cull_front, r.cull_back, r.ccw_is_front, r.poly_offset_enable),
        );
    }

    /// Program A8XX bindless descriptor base addresses (`SP_GFX_BINDLESS_BASE[0..7]` or `SP_CS_BINDLESS_BASE[0..7]`).
    /// Sets lower 2 bits (`va | 3`) to select 64-byte descriptor slot stride (`DESC_64B`).
    pub fn emit_bindless_bases(&mut self, is_compute: bool, bases: &[(u32, u64)]) {
        let base_reg = if is_compute {
            reg::SP_CS_BINDLESS_BASE_0
        } else {
            gfx_reg::SP_GFX_BINDLESS_BASE_0
        };
        for &(slot, va) in bases {
            if slot < 8 {
                let encoded = if va != 0 { (va & !0x3f) | 3 } else { 0 };
                self.emit_reg64(base_reg + slot * 2, encoded);
            }
        }
    }

    /// Emit A8XX graphics push constants directly into `SP_SHARED_CONSTANT_GFX` (`0xab30`, up to 128 dwords / 512B).
    pub fn emit_push_constants_a8xx(&mut self, offset_dwords: u32, dwords: &[u32]) {
        if dwords.is_empty() || offset_dwords >= 128 {
            return;
        }
        let max_len = (128 - offset_dwords as usize).min(dwords.len());
        self.emit_pkt4(gfx_reg::SP_SHARED_CONSTANT_GFX + offset_dwords, max_len as u32);
        for &w in &dwords[..max_len] {
            self.emit(w);
        }
    }

    /// Emit hardware A2D 2D copy / scaled blit (`CP_BLIT = 0x2c`) using fixed A8XX `GRAS_A2D_DEST_TL/BR` (`0x8505/0x8506`).
    pub fn emit_a2d_copy_or_blit(&mut self, b: &GfxA2dBlit) {
        if b.src_iova == 0
            || b.dst_iova == 0
            || b.src_width == 0
            || b.src_height == 0
            || b.dst_width == 0
            || b.dst_height == 0
            || b.src_pitch < 64
            || b.dst_pitch < 64
        {
            return;
        }
        let sx0 = b.src_rect[0].min(b.src_width - 1);
        let sy0 = b.src_rect[1].min(b.src_height - 1);
        let sx1 = b.src_rect[2].min(b.src_width - 1).max(sx0);
        let sy1 = b.src_rect[3].min(b.src_height - 1).max(sy0);
        let dx0 = b.dst_rect[0].min(b.dst_width - 1);
        let dy0 = b.dst_rect[1].min(b.dst_height - 1);
        let dx1 = b.dst_rect[2].min(b.dst_width - 1).max(dx0);
        let dy1 = b.dst_rect[3].min(b.dst_height - 1).max(dy0);

        self.emit_gfx_preamble();
        self.emit_thread_control(1 | (1 << 27));
        self.emit_set_mode(0);
        self.emit_set_marker(0x0c); // RM6_BLIT2DSCALE

        let blt_cntl = ((b.linear_filter as u32) << 8) | ((b.dst_hw_fmt & 0xff) << 12);
        self.emit_reg(gfx_reg::GRAS_A2D_BLT_CNTL, blt_cntl);
        self.emit_reg(gfx_reg::RB_A2D_BLT_CNTL, blt_cntl);
        self.emit_reg(gfx_reg::TPL1_A2D_BLT_CNTL, blt_cntl);
        self.emit_pkt4(gfx_reg::GRAS_A2D_SRC_XMIN, 6);
        self.emit(sx0 << 8);
        self.emit(sx1 << 8);
        self.emit(sy0 << 8);
        self.emit(sy1 << 8);
        self.emit(reg_xy(dx0, dy0));
        self.emit(reg_xy(dx1, dy1));

        let src_info = (b.src_hw_fmt & 0xff) | ((b.src_tile_mode & 0x3) << 8) | ((b.src_swap & 0x3) << 10);
        self.emit_pkt4(gfx_reg::TPL1_A2D_SRC_TEXTURE_INFO, 5);
        self.emit(src_info);
        self.emit((b.src_width & 0x7fff) | ((b.src_height & 0x7fff) << 15));
        self.emit_qw(b.src_iova);
        self.emit(b.src_pitch >> 6);

        let dst_info = (b.dst_hw_fmt & 0xff) | ((b.dst_tile_mode & 0x3) << 8) | ((b.dst_swap & 0x3) << 10);
        self.emit_pkt4(gfx_reg::RB_A2D_DEST_BUFFER_INFO, 4);
        self.emit(dst_info);
        self.emit_qw(b.dst_iova);
        self.emit(b.dst_pitch >> 6);
        self.emit_reg(gfx_reg::SP_A2D_OUTPUT_INFO, b.dst_hw_fmt & 0xff);

        self.emit_pkt7(gfx_pm4_op::CP_BLIT, 1);
        self.emit(fmt::BLIT_OP_SCALE);
        self.emit_ordered_barrier();
        self.emit_flush_for_cpu_readback(false);
    }

    /// Emit exact A8XX CCU + UCHE flush sequence for CPU readback coherency:
    /// `CCU_CLEAN_COLOR` (0x21) -> `CCU_INVALIDATE_COLOR` (0x19) -> `CCU_RESOLVE_CLEAN` (0x1a)
    /// -> `CACHE_CLEAN` (0x31) -> `CP_WAIT_MEM_WRITES` -> `WFI`.
    pub fn emit_flush_for_cpu_readback(&mut self, include_resolve_clean: bool) {
        self.emit_event_write7(gpu_event::CCU_CLEAN_COLOR);
        self.emit_event_write7(gpu_event::CCU_CLEAN_DEPTH);
        self.emit_event_write7(gpu_event::CCU_INVALIDATE_COLOR);
        self.emit_event_write7(gpu_event::CCU_INVALIDATE_DEPTH);
        if include_resolve_clean {
            self.emit_event_write7(gpu_event::CCU_RESOLVE_CLEAN);
        }
        self.emit_event_write7(gpu_event::CACHE_CLEAN);
        self.emit_event_write7(gpu_event::CACHE_INVALIDATE);
        self.emit_wait_mem_writes();
        self.emit_wait_for_idle();
        self.emit_thread_control(3); // restore CP_SET_THREAD_BOTH
    }

    /// Emit a complete **Sysmem Direct Render** (`RM6_DIRECT_RENDER`) pass:
    /// optional `BLIT_EVENT_CLEAR` + optional VS/FS draw calls + A8XX CPU-coherent flush.
    pub fn emit_sysmem_render_pass(
        &mut self,
        rt: &GfxRenderTarget,
        pipeline: Option<&GfxPipelineState>,
        draws: &[GfxDrawCall],
    ) {
        self.emit_sysmem_render_pass_with_state(rt, pipeline, draws, None, None, None);
    }

    /// Emit a complete **Sysmem Direct Render** (`RM6_DIRECT_RENDER`) pass with optional
    /// dynamic viewport, dynamic scissor, and direct VS constants (`c0..`).
    pub fn emit_sysmem_render_pass_with_state(
        &mut self,
        rt: &GfxRenderTarget,
        pipeline: Option<&GfxPipelineState>,
        draws: &[GfxDrawCall],
        viewport: Option<GfxViewport>,
        scissor: Option<GfxScissor>,
        vs_consts: Option<&[u32]>,
    ) {
        self.emit_sysmem_render_pass_full(rt, pipeline, draws, &[], viewport, scissor, vs_consts, None);
    }

    /// Emit a complete **Sysmem Direct Render** pass with optional VFD vertex buffers,
    /// indexed draws, dynamic viewport/scissor, and direct VS constants.
    #[allow(clippy::too_many_arguments)]
    pub fn emit_sysmem_render_pass_full(
        &mut self,
        rt: &GfxRenderTarget,
        pipeline: Option<&GfxPipelineState>,
        draws: &[GfxDrawCall],
        idraws: &[GfxIndexedDrawCall],
        viewport: Option<GfxViewport>,
        scissor: Option<GfxScissor>,
        vs_consts: Option<&[u32]>,
        vfd: Option<(&[GfxVertexBinding], &[GfxVertexAttr])>,
    ) {
        if rt.gpuaddr == 0 || rt.width == 0 || rt.height == 0 || rt.pitch_bytes < 64 {
            return;
        }
        let w = rt.width;
        let h = rt.height;
        let vp = viewport.unwrap_or(GfxViewport {
            x: 0.0,
            y: 0.0,
            width: w as f32,
            height: h as f32,
            min_depth: 0.0,
            max_depth: 1.0,
        });

        self.emit_gfx_preamble();
        self.emit_thread_control(1 | (1 << 27)); // CP_SET_THREAD_BR | CONCURRENT_BIN_DISABLE

        self.emit_window_offset(0, 0);
        self.emit_viewport_and_scissors_dyn(0, 0, w - 1, h - 1, vp, scissor);
        self.emit_bin_size(0, 0, 0); // RENDERING_PASS, sysmem
        self.emit_reg(gfx_reg::RB_MRT_GMEM_DIMENSION_0, 0);

        // Sysmem begin regs (exact Mesa tu6_sysmem_render_begin<A8XX> order)
        self.emit_reg(gfx_reg::RB_BUFFER_CNTL, 0x3ff); // all RTs + Z/S in sysmem
        self.emit_reg(gfx_reg::RB_CLEAR_TARGET, 0x0); // CLEAR_MODE_SYSMEM
        self.emit_set_marker(marker::RM6_DIRECT_RENDER);
        self.emit_skip_ib2_global(false);

        // tu_emit_cache_flush_ccu(TU_CMD_CCU_SYSMEM): flush/inv CCU -> RB_CCU_CACHE_CNTL -> BOTH -> VPC -> BR
        self.emit_event_write7(gpu_event::CCU_CLEAN_COLOR);
        self.emit_event_write7(gpu_event::CCU_CLEAN_DEPTH);
        self.emit_event_write7(gpu_event::CCU_INVALIDATE_COLOR);
        self.emit_event_write7(gpu_event::CCU_INVALIDATE_DEPTH);
        self.emit_wait_for_idle();
        self.emit_reg(gfx_reg::RB_CCU_CACHE_CNTL, RB_CCU_CACHE_CNTL_A825_SYSMEM);
        self.emit_thread_control(3); // CP_SET_THREAD_BOTH for VPC GMEM carveout
        self.emit_vpc_gmem_buffers(false);
        self.emit_thread_control(1 | (1 << 27)); // CP_SET_THREAD_BR | CONCURRENT_BIN_DISABLE
        self.emit_wait_for_idle();

        self.emit_set_visibility_override(true);
        self.emit_set_mode(0);

        self.emit_mrt0_state(rt, 0);

        if let Some(rgba8) = rt.clear_color_rgba8 {
            self.emit_blit_event_clear(rt, 0, 0, w - 1, h - 1, rgba8, 0);
            self.emit_event_write7(gpu_event::CCU_RESOLVE_CLEAN);
            self.emit_event_write7(gpu_event::CCU_INVALIDATE_COLOR);
            self.emit_wait_for_idle();
        }

        if let Some(pipe) = pipeline {
            if !draws.is_empty() || !idraws.is_empty() {
                self.emit_gfx_pipeline(pipe);
                if let Some((bindings, attrs)) = vfd {
                    if !attrs.is_empty() {
                        self.emit_vfd_vertex_input(bindings, attrs, pipe.vs_vertex_id_regid, REGID_UNUSED);
                    }
                }
                if let Some(vc) = vs_consts {
                    self.emit_vs_consts_direct(0, vc);
                }
                for d in draws {
                    self.emit_draw_non_indexed(d, false);
                }
                for id in idraws {
                    self.emit_draw_indexed(id, false);
                }
            }
        }

        self.emit_flush_for_cpu_readback(true);
    }

    /// Emit a complete **GMEM 2.375 MiB Tiled Binned Render + Resolve** pass on Adreno 825:
    /// subdivides `(width, height)` into 64x32-aligned tiles within the 928 KiB usable GMEM budget,
    /// clears each tile in GMEM, draws VS/FS geometry into GMEM, and resolves each tile to Sysmem!
    pub fn emit_gmem_render_pass(
        &mut self,
        rt: &GfxRenderTarget,
        pipeline: Option<&GfxPipelineState>,
        draws: &[GfxDrawCall],
    ) {
        self.emit_gmem_render_pass_with_state(rt, pipeline, draws, None, None, None);
    }

    /// Emit a complete **GMEM 2.375 MiB Tiled Binned Render + Resolve** pass with optional
    /// dynamic viewport, dynamic scissor, and direct VS constants (`c0..`).
    pub fn emit_gmem_render_pass_with_state(
        &mut self,
        rt: &GfxRenderTarget,
        pipeline: Option<&GfxPipelineState>,
        draws: &[GfxDrawCall],
        viewport: Option<GfxViewport>,
        scissor: Option<GfxScissor>,
        vs_consts: Option<&[u32]>,
    ) {
        self.emit_gmem_render_pass_full(rt, pipeline, draws, &[], viewport, scissor, vs_consts, None);
    }

    /// Emit a complete **GMEM 2.375 MiB Tiled Binned Render + Resolve** pass with optional
    /// VFD vertex buffers, indexed draws, dynamic viewport/scissor, and direct VS constants.
    #[allow(clippy::too_many_arguments)]
    pub fn emit_gmem_render_pass_full(
        &mut self,
        rt: &GfxRenderTarget,
        pipeline: Option<&GfxPipelineState>,
        draws: &[GfxDrawCall],
        idraws: &[GfxIndexedDrawCall],
        viewport: Option<GfxViewport>,
        scissor: Option<GfxScissor>,
        vs_consts: Option<&[u32]>,
        vfd: Option<(&[GfxVertexBinding], &[GfxVertexAttr])>,
    ) {
        if rt.gpuaddr == 0 || rt.width == 0 || rt.height == 0 || rt.pitch_bytes < 64 {
            return;
        }
        let w = rt.width;
        let h = rt.height;
        let vp = viewport.unwrap_or(GfxViewport {
            x: 0.0,
            y: 0.0,
            width: w as f32,
            height: h as f32,
            min_depth: 0.0,
            max_depth: 1.0,
        });
        let (bin_w, bin_h, nbins_x, nbins_y) = compute_a825_gmem_bins(w, h, 4);

        self.emit_gfx_preamble();

        // GMEM cache carve-out & mode setup
        self.emit_thread_control(1 | (1 << 27)); // CP_SET_THREAD_BR | CONCURRENT_BIN_DISABLE
        self.emit_event_write7(gpu_event::CCU_CLEAN_COLOR);
        self.emit_event_write7(gpu_event::CCU_CLEAN_DEPTH);
        self.emit_event_write7(gpu_event::CCU_INVALIDATE_COLOR);
        self.emit_event_write7(gpu_event::CCU_INVALIDATE_DEPTH);
        self.emit_wait_for_idle();
        self.emit_reg(gfx_reg::RB_CCU_CACHE_CNTL, RB_CCU_CACHE_CNTL_A825_GMEM);
        self.emit_thread_control(3); // CP_SET_THREAD_BOTH for VPC GMEM carveout
        self.emit_vpc_gmem_buffers(true);
        self.emit_thread_control(1 | (1 << 27)); // CP_SET_THREAD_BR | CONCURRENT_BIN_DISABLE
        self.emit_wait_for_idle();
        self.emit_reg(gfx_reg::RB_BUFFER_CNTL, 0x0); // all RTs in GMEM
        self.emit_reg(gfx_reg::RB_CLEAR_TARGET, 0x1); // CLEAR_MODE_GMEM
        self.emit_reg(gfx_reg::RB_MRT_GMEM_DIMENSION_0, rb_mrt_gmem_dim(bin_w, bin_h));
        self.emit_bin_size(bin_w, bin_h, 0); // RENDERING_PASS
        self.emit_skip_ib2_global(false);
        self.emit_set_visibility_override(true); // brute-force tile render (no visibility stream needed)
        self.emit_set_mode(0);

        self.emit_mrt0_state(rt, 0);
        if let Some(pipe) = pipeline {
            if !draws.is_empty() || !idraws.is_empty() {
                self.emit_gfx_pipeline(pipe);
                if let Some((bindings, attrs)) = vfd {
                    if !attrs.is_empty() {
                        self.emit_vfd_vertex_input(bindings, attrs, pipe.vs_vertex_id_regid, REGID_UNUSED);
                    }
                }
                if let Some(vc) = vs_consts {
                    self.emit_vs_consts_direct(0, vc);
                }
            }
        }

        // Iterate every GMEM tile
        for ty in 0..nbins_y {
            let y1 = ty * bin_h;
            let y2 = ((ty + 1) * bin_h).min(h) - 1;
            for tx in 0..nbins_x {
                let x1 = tx * bin_w;
                let x2 = ((tx + 1) * bin_w).min(w) - 1;

                // 1. Begin tile render in GMEM
                self.emit_set_marker(marker::RM6_BIN_RENDER_START | marker::USES_GMEM);
                self.emit_window_offset(x1, y1);
                self.emit_viewport_and_scissors_dyn(x1, y1, x2, y2, vp, scissor);

                // 2. Clear tile in GMEM
                if let Some(rgba8) = rt.clear_color_rgba8 {
                    self.emit_blit_event_clear(rt, x1, y1, x2, y2, rgba8, 0);
                    self.emit_wait_for_idle();
                }

                // 3. Draw geometry into GMEM tile
                if pipeline.is_some() {
                    for d in draws {
                        self.emit_draw_non_indexed(d, false);
                    }
                    for id in idraws {
                        self.emit_draw_indexed(id, false);
                    }
                }

                // Note: RM6_BIN_END_OF_DRAWS is ONLY for HW binning (use_hw_binning=true)!
                // In brute-force tile mode (CP_SET_VISIBILITY_OVERRIDE=1), go directly to RM6_BIN_RESOLVE.

                // 4. Resolve GMEM tile -> Sysmem
                self.emit_set_marker(marker::RM6_BIN_RESOLVE | marker::USES_GMEM);
                self.emit_gmem_resolve_store(rt, x1, y1, x2, y2, 0);
                self.emit_wait_for_idle();
                self.emit_set_marker(marker::RM6_BIN_RENDER_END);
            }
        }

        // Flush resolve + caches and restore CP_SET_THREAD_BOTH
        self.emit_event_write7(gpu_event::CCU_RESOLVE_CLEAN);
        self.emit_event_write7(gpu_event::CCU_INVALIDATE_COLOR);
        self.emit_event_write7(gpu_event::CCU_INVALIDATE_DEPTH);
        self.emit_event_write7(gpu_event::CACHE_CLEAN);
        self.emit_wait_mem_writes();
        self.emit_wait_for_idle();
        self.emit_thread_control(3); // restore CP_SET_THREAD_BOTH
    }
}

/// Optional per-pass depth/stencil, blend, raster, FS constants, and bindless descriptor state.
#[derive(Debug, Clone, Copy, Default)]
pub struct GfxRenderPassExtras<'a> {
    pub depth_target: Option<GfxDepthTarget>,
    pub depth_stencil: Option<GfxDepthStencilState>,
    pub blend: Option<GfxBlendState>,
    pub raster: Option<GfxRasterState>,
    pub fs_consts: Option<&'a [u32]>,
    pub bindless_bases: &'a [(u32, u64)],
}

impl CmdStream {
    /// Emit a complete **Sysmem Direct Render** pass with optional depth/stencil, blend,
    /// rasterizer, VFD vertex buffers, indexed draws, dynamic viewport/scissor, VS/FS constants,
    /// and bindless texture/sampler descriptor bases.
    #[allow(clippy::too_many_arguments)]
    pub fn emit_sysmem_render_pass_ext(
        &mut self,
        rt: &GfxRenderTarget,
        pipeline: Option<&GfxPipelineState>,
        draws: &[GfxDrawCall],
        idraws: &[GfxIndexedDrawCall],
        viewport: Option<GfxViewport>,
        scissor: Option<GfxScissor>,
        vs_consts: Option<&[u32]>,
        vfd: Option<(&[GfxVertexBinding], &[GfxVertexAttr])>,
        extras: Option<&GfxRenderPassExtras<'_>>,
    ) {
        if rt.gpuaddr == 0 || rt.width == 0 || rt.height == 0 || rt.pitch_bytes < 64 {
            return;
        }
        let w = rt.width;
        let h = rt.height;
        let vp = viewport.unwrap_or(GfxViewport {
            x: 0.0,
            y: 0.0,
            width: w as f32,
            height: h as f32,
            min_depth: 0.0,
            max_depth: 1.0,
        });

        self.emit_gfx_preamble();
        self.emit_thread_control(1 | (1 << 27)); // CP_SET_THREAD_BR | CONCURRENT_BIN_DISABLE

        self.emit_window_offset(0, 0);
        self.emit_viewport_and_scissors_dyn(0, 0, w - 1, h - 1, vp, scissor);
        self.emit_bin_size(0, 0, 0); // RENDERING_PASS, sysmem
        self.emit_reg(gfx_reg::RB_MRT_GMEM_DIMENSION_0, 0);

        // Sysmem begin regs (exact Mesa tu6_sysmem_render_begin<A8XX> order)
        self.emit_reg(gfx_reg::RB_BUFFER_CNTL, 0x3ff); // all RTs + Z/S in sysmem
        self.emit_reg(gfx_reg::RB_CLEAR_TARGET, 0x0); // CLEAR_MODE_SYSMEM
        self.emit_set_marker(marker::RM6_DIRECT_RENDER);
        self.emit_skip_ib2_global(false);

        // tu_emit_cache_flush_ccu(TU_CMD_CCU_SYSMEM): flush/inv CCU -> RB_CCU_CACHE_CNTL -> BOTH -> VPC -> BR
        self.emit_event_write7(gpu_event::CCU_CLEAN_COLOR);
        self.emit_event_write7(gpu_event::CCU_CLEAN_DEPTH);
        self.emit_event_write7(gpu_event::CCU_INVALIDATE_COLOR);
        self.emit_event_write7(gpu_event::CCU_INVALIDATE_DEPTH);
        self.emit_wait_for_idle();
        self.emit_reg(gfx_reg::RB_CCU_CACHE_CNTL, RB_CCU_CACHE_CNTL_A825_SYSMEM);
        self.emit_thread_control(3); // CP_SET_THREAD_BOTH for VPC GMEM carveout
        self.emit_vpc_gmem_buffers(false);
        self.emit_thread_control(1 | (1 << 27)); // CP_SET_THREAD_BR | CONCURRENT_BIN_DISABLE
        self.emit_wait_for_idle();

        self.emit_set_visibility_override(true);
        self.emit_set_mode(0);

        self.emit_mrt0_state(rt, 0);
        if let Some(dt) = extras.and_then(|e| e.depth_target) {
            self.emit_depth_target(&dt, 0);
        } else {
            self.emit_reg(gfx_reg::RB_DEPTH_BUFFER_INFO, 0);
            self.emit_reg(gfx_reg::GRAS_SU_DEPTH_BUFFER_INFO, 0);
        }

        if let Some(rgba8) = rt.clear_color_rgba8 {
            self.emit_blit_event_clear(rt, 0, 0, w - 1, h - 1, rgba8, 0);
            self.emit_event_write7(gpu_event::CCU_RESOLVE_CLEAN);
            self.emit_event_write7(gpu_event::CCU_INVALIDATE_COLOR);
            self.emit_wait_for_idle();
        }

        if let Some(pipe) = pipeline {
            if !draws.is_empty() || !idraws.is_empty() {
                self.emit_gfx_pipeline(pipe);
                if let Some(ex) = extras {
                    if let Some(ds) = ex.depth_stencil {
                        self.emit_depth_stencil_state(&ds);
                    }
                    if let Some(bl) = ex.blend {
                        self.emit_blend_state(0, &bl);
                    }
                    if let Some(ra) = ex.raster {
                        self.emit_raster_state(&ra);
                    }
                    if !ex.bindless_bases.is_empty() {
                        self.emit_bindless_bases(false, ex.bindless_bases);
                    }
                    if let Some(fc) = ex.fs_consts {
                        self.emit_fs_consts_direct(0, fc);
                    }
                }
                if let Some((bindings, attrs)) = vfd {
                    if !attrs.is_empty() {
                        self.emit_vfd_vertex_input(bindings, attrs, pipe.vs_vertex_id_regid, REGID_UNUSED);
                    }
                }
                if let Some(vc) = vs_consts {
                    self.emit_vs_consts_direct(0, vc);
                }
                for d in draws {
                    self.emit_draw_non_indexed(d, false);
                }
                for id in idraws {
                    self.emit_draw_indexed(id, false);
                }
            }
        }

        self.emit_flush_for_cpu_readback(true);
    }

    /// Emit a complete **GMEM 2.375 MiB Tiled Binned Render + Resolve** pass with optional
    /// blend, rasterizer, FS constants, and bindless descriptor state.
    #[allow(clippy::too_many_arguments)]
    pub fn emit_gmem_render_pass_ext(
        &mut self,
        rt: &GfxRenderTarget,
        pipeline: Option<&GfxPipelineState>,
        draws: &[GfxDrawCall],
        idraws: &[GfxIndexedDrawCall],
        viewport: Option<GfxViewport>,
        scissor: Option<GfxScissor>,
        vs_consts: Option<&[u32]>,
        vfd: Option<(&[GfxVertexBinding], &[GfxVertexAttr])>,
        extras: Option<&GfxRenderPassExtras<'_>>,
    ) {
        // When a depth target is bound, execute via Sysmem Direct Render so depth writes & tests
        // hit the sysmem depth attachment directly without requiring GMEM depth resolve.
        if extras.and_then(|e| e.depth_target).is_some() {
            self.emit_sysmem_render_pass_ext(
                rt, pipeline, draws, idraws, viewport, scissor, vs_consts, vfd, extras,
            );
            return;
        }
        if rt.gpuaddr == 0 || rt.width == 0 || rt.height == 0 || rt.pitch_bytes < 64 {
            return;
        }
        let w = rt.width;
        let h = rt.height;
        let vp = viewport.unwrap_or(GfxViewport {
            x: 0.0,
            y: 0.0,
            width: w as f32,
            height: h as f32,
            min_depth: 0.0,
            max_depth: 1.0,
        });
        let (bin_w, bin_h, nbins_x, nbins_y) = compute_a825_gmem_bins(w, h, 4);

        self.emit_gfx_preamble();
        self.emit_thread_control(1 | (1 << 27));
        self.emit_event_write7(gpu_event::CCU_CLEAN_COLOR);
        self.emit_event_write7(gpu_event::CCU_CLEAN_DEPTH);
        self.emit_event_write7(gpu_event::CCU_INVALIDATE_COLOR);
        self.emit_event_write7(gpu_event::CCU_INVALIDATE_DEPTH);
        self.emit_wait_for_idle();
        self.emit_reg(gfx_reg::RB_CCU_CACHE_CNTL, RB_CCU_CACHE_CNTL_A825_GMEM);
        self.emit_thread_control(3);
        self.emit_vpc_gmem_buffers(true);
        self.emit_thread_control(1 | (1 << 27));
        self.emit_wait_for_idle();
        self.emit_reg(gfx_reg::RB_BUFFER_CNTL, 0x0);
        self.emit_reg(gfx_reg::RB_CLEAR_TARGET, 0x1);
        self.emit_reg(gfx_reg::RB_MRT_GMEM_DIMENSION_0, rb_mrt_gmem_dim(bin_w, bin_h));
        self.emit_bin_size(bin_w, bin_h, 0);
        self.emit_skip_ib2_global(false);
        self.emit_set_visibility_override(true);
        self.emit_set_mode(0);

        self.emit_mrt0_state(rt, 0);
        if let Some(pipe) = pipeline {
            if !draws.is_empty() || !idraws.is_empty() {
                self.emit_gfx_pipeline(pipe);
                if let Some(ex) = extras {
                    if let Some(bl) = ex.blend {
                        self.emit_blend_state(0, &bl);
                    }
                    if let Some(ra) = ex.raster {
                        self.emit_raster_state(&ra);
                    }
                    if !ex.bindless_bases.is_empty() {
                        self.emit_bindless_bases(false, ex.bindless_bases);
                    }
                    if let Some(fc) = ex.fs_consts {
                        self.emit_fs_consts_direct(0, fc);
                    }
                }
                if let Some((bindings, attrs)) = vfd {
                    if !attrs.is_empty() {
                        self.emit_vfd_vertex_input(bindings, attrs, pipe.vs_vertex_id_regid, REGID_UNUSED);
                    }
                }
                if let Some(vc) = vs_consts {
                    self.emit_vs_consts_direct(0, vc);
                }
            }
        }

        for ty in 0..nbins_y {
            let y1 = ty * bin_h;
            let y2 = ((ty + 1) * bin_h).min(h) - 1;
            for tx in 0..nbins_x {
                let x1 = tx * bin_w;
                let x2 = ((tx + 1) * bin_w).min(w) - 1;
                self.emit_set_marker(marker::RM6_BIN_RENDER_START | marker::USES_GMEM);
                self.emit_window_offset(x1, y1);
                self.emit_viewport_and_scissors_dyn(x1, y1, x2, y2, vp, scissor);
                if let Some(rgba8) = rt.clear_color_rgba8 {
                    self.emit_blit_event_clear(rt, x1, y1, x2, y2, rgba8, 0);
                    self.emit_wait_for_idle();
                }
                if pipeline.is_some() {
                    for d in draws {
                        self.emit_draw_non_indexed(d, false);
                    }
                    for id in idraws {
                        self.emit_draw_indexed(id, false);
                    }
                }
                self.emit_set_marker(marker::RM6_BIN_RESOLVE | marker::USES_GMEM);
                self.emit_gmem_resolve_store(rt, x1, y1, x2, y2, 0);
                self.emit_wait_for_idle();
                self.emit_set_marker(marker::RM6_BIN_RENDER_END);
            }
        }

        self.emit_flush_for_cpu_readback(true);
    }

    fn emit_draw_item(
        &mut self,
        item: &GfxDrawItem,
        tile_x1: u32,
        tile_y1: u32,
        tile_x2: u32,
        tile_y2: u32,
        rt_w: u32,
        rt_h: u32,
        num_mrts: usize,
        emit_depth: bool,
        prev_pipe: &mut Option<(u64, u64, bool)>,
    ) {
        let pipe_key = (
            item.pipeline.vs_iova,
            item.pipeline.fs_iova,
            item.vfd_attrs.is_empty(),
        );
        if *prev_pipe != Some(pipe_key) {
            self.emit_gfx_pipeline(&item.pipeline);
            let n = if item.pipeline.fs_has_color_out {
                num_mrts.min(8)
            } else {
                0
            };
            let output_mask: u32 = match n {
                0 => 0,
                8 => 0xffff_ffff,
                m => (1u32 << (m * 4)) - 1,
            };
            self.emit_reg(gfx_reg::SP_PS_OUTPUT_MASK, output_mask);
            self.emit_reg(gfx_reg::SP_PS_MRT_CNTL, n as u32);
            self.emit_reg(gfx_reg::RB_PS_OUTPUT_MASK, output_mask);
            self.emit_reg(gfx_reg::RB_PS_MRT_CNTL, n as u32);
            if n == 0 {
                self.emit_reg(gfx_reg::SP_PS_OUTPUT_REG_0, 0);
            } else {
                let base_gpr = item.pipeline.fs_out_color_regid / 4;
                let max_gpr = item.pipeline.fs_full_regs.max(1);
                for i in 0..(n as u32) {
                    let reg = if base_gpr + i < max_gpr {
                        item.pipeline.fs_out_color_regid + i * 4
                    } else {
                        item.pipeline.fs_out_color_regid
                    };
                    self.emit_reg(gfx_reg::SP_PS_OUTPUT_REG_0 + i, reg & 0xff);
                }
            }
            *prev_pipe = Some(pipe_key);
        }
        let vp = item.viewport.unwrap_or(GfxViewport {
            x: 0.0,
            y: 0.0,
            width: rt_w as f32,
            height: rt_h as f32,
            min_depth: 0.0,
            max_depth: 1.0,
        });
        self.emit_viewport_and_scissors_dyn(tile_x1, tile_y1, tile_x2, tile_y2, vp, item.scissor);
        if emit_depth {
            if let Some(ds) = item.depth_stencil {
                self.emit_depth_stencil_state(&ds);
            }
        }
        if let Some(bl) = item.blend {
            for i in 0..(num_mrts.min(8) as u32) {
                self.emit_blend_state(i, &bl);
            }
        }
        if let Some(ra) = item.raster {
            self.emit_raster_state(&ra);
        }
        if item.bindless_bases.iter().any(|&b| b != 0) {
            let bases = [
                (0u32, item.bindless_bases[0]),
                (1u32, item.bindless_bases[1]),
                (2u32, item.bindless_bases[2]),
                (3u32, item.bindless_bases[3]),
            ];
            self.emit_bindless_bases(false, &bases);
        }
        if let Some(ref fc) = item.fs_consts {
            self.emit_fs_consts_direct(0, fc);
        }
        if !item.vfd_attrs.is_empty() && !item.vfd_bindings.is_empty() {
            self.emit_vfd_vertex_input(
                &item.vfd_bindings,
                &item.vfd_attrs,
                item.pipeline.vs_vertex_id_regid,
                REGID_UNUSED,
            );
        }
        if let Some(ref vc) = item.vs_consts {
            self.emit_vs_consts_direct(0, vc);
        }
        match &item.draw {
            GfxDrawKind::NonIndexed(d) => self.emit_draw_non_indexed(d, false),
            GfxDrawKind::Indexed(id) => self.emit_draw_indexed(id, false),
        }
    }

    /// Emit a **Sysmem Direct Render** pass supporting 0..=8 MRTs (including depth-only passes
    /// when `rts` is empty and `depth_target` is `Some`).
    pub fn emit_sysmem_render_pass_mrt(
        &mut self,
        rts: &[GfxRenderTarget],
        fb_w: u32,
        fb_h: u32,
        depth_target: Option<GfxDepthTarget>,
        items: &[GfxDrawItem],
    ) {
        if (rts.is_empty() && depth_target.is_none()) || fb_w == 0 || fb_h == 0 {
            return;
        }
        for rt in rts {
            if rt.gpuaddr == 0 || rt.width == 0 || rt.height == 0 || rt.pitch_bytes < 64 {
                return;
            }
        }
        let w = fb_w;
        let h = fb_h;
        let default_vp = GfxViewport {
            x: 0.0,
            y: 0.0,
            width: w as f32,
            height: h as f32,
            min_depth: 0.0,
            max_depth: 1.0,
        };

        self.emit_gfx_preamble();
        self.emit_thread_control(1 | (1 << 27));
        self.emit_window_offset(0, 0);
        self.emit_viewport_and_scissors_dyn(0, 0, w - 1, h - 1, default_vp, None);
        self.emit_bin_size(0, 0, 0);
        self.emit_reg(gfx_reg::RB_MRT_GMEM_DIMENSION_0, 0);

        self.emit_reg(gfx_reg::RB_BUFFER_CNTL, 0x3ff);
        self.emit_reg(gfx_reg::RB_CLEAR_TARGET, 0x0);
        self.emit_set_marker(marker::RM6_DIRECT_RENDER);
        self.emit_skip_ib2_global(false);

        self.emit_event_write7(gpu_event::CCU_CLEAN_COLOR);
        self.emit_event_write7(gpu_event::CCU_CLEAN_DEPTH);
        self.emit_event_write7(gpu_event::CCU_INVALIDATE_COLOR);
        self.emit_event_write7(gpu_event::CCU_INVALIDATE_DEPTH);
        self.emit_wait_for_idle();
        self.emit_reg(gfx_reg::RB_CCU_CACHE_CNTL, RB_CCU_CACHE_CNTL_A825_SYSMEM);
        self.emit_thread_control(3);
        self.emit_vpc_gmem_buffers(false);
        self.emit_thread_control(1 | (1 << 27));
        self.emit_wait_for_idle();

        self.emit_set_visibility_override(true);
        self.emit_set_mode(0);

        self.emit_mrt_state(rts, 0);
        let has_depth = depth_target.is_some();
        if let Some(dt) = depth_target {
            self.emit_depth_target(&dt, 0);
        } else {
            self.emit_reg(gfx_reg::RB_DEPTH_BUFFER_INFO, 0);
            self.emit_reg(gfx_reg::GRAS_SU_DEPTH_BUFFER_INFO, 0);
            self.emit_reg(gfx_reg::RB_DEPTH_CNTL, 0);
            self.emit_reg(gfx_reg::GRAS_SU_DEPTH_CNTL, 0);
            self.emit_reg(gfx_reg::RB_STENCIL_CNTL, 0);
            self.emit_reg(gfx_reg::GRAS_SU_STENCIL_CNTL, 0);
        }

        let mut cleared_any = false;
        for rt in rts {
            if let Some(rgba8) = rt.clear_color_rgba8 {
                let cw = rt.width.min(w);
                let ch = rt.height.min(h);
                if cw > 0 && ch > 0 {
                    self.emit_blit_event_clear(rt, 0, 0, cw - 1, ch - 1, rgba8, 0);
                    cleared_any = true;
                }
            }
        }
        if cleared_any {
            self.emit_event_write7(gpu_event::CCU_RESOLVE_CLEAN);
            self.emit_event_write7(gpu_event::CCU_INVALIDATE_COLOR);
            self.emit_wait_for_idle();
        }

        let mut prev_pipe = None;
        for item in items {
            self.emit_draw_item(item, 0, 0, w - 1, h - 1, w, h, rts.len(), has_depth, &mut prev_pipe);
        }

        self.emit_flush_for_cpu_readback(true);
    }

    /// Emit a **Sysmem Direct Render** pass replaying each `GfxDrawItem` with its own
    /// pipeline, UBO/push constants, bindless texture/sampler table, VFD, and dynamic state.
    pub fn emit_sysmem_render_pass_multi(
        &mut self,
        rt: &GfxRenderTarget,
        depth_target: Option<GfxDepthTarget>,
        items: &[GfxDrawItem],
    ) {
        self.emit_sysmem_render_pass_mrt(
            core::slice::from_ref(rt),
            rt.width,
            rt.height,
            depth_target,
            items,
        );
    }

    /// Emit a **GMEM Tiled Binned Render + Resolve** pass replaying each `GfxDrawItem`
    /// with its own per-draw state across every bin tile.
    pub fn emit_gmem_render_pass_multi(
        &mut self,
        rt: &GfxRenderTarget,
        depth_target: Option<GfxDepthTarget>,
        items: &[GfxDrawItem],
    ) {
        if depth_target.is_some() {
            self.emit_sysmem_render_pass_multi(rt, depth_target, items);
            return;
        }
        if rt.gpuaddr == 0 || rt.width == 0 || rt.height == 0 || rt.pitch_bytes < 64 {
            return;
        }
        let w = rt.width;
        let h = rt.height;
        let default_vp = GfxViewport {
            x: 0.0,
            y: 0.0,
            width: w as f32,
            height: h as f32,
            min_depth: 0.0,
            max_depth: 1.0,
        };
        let (bin_w, bin_h, nbins_x, nbins_y) = compute_a825_gmem_bins(w, h, 4);

        self.emit_gfx_preamble();
        self.emit_thread_control(1 | (1 << 27));
        self.emit_event_write7(gpu_event::CCU_CLEAN_COLOR);
        self.emit_event_write7(gpu_event::CCU_CLEAN_DEPTH);
        self.emit_event_write7(gpu_event::CCU_INVALIDATE_COLOR);
        self.emit_event_write7(gpu_event::CCU_INVALIDATE_DEPTH);
        self.emit_wait_for_idle();
        self.emit_reg(gfx_reg::RB_CCU_CACHE_CNTL, RB_CCU_CACHE_CNTL_A825_GMEM);
        self.emit_thread_control(3);
        self.emit_vpc_gmem_buffers(true);
        self.emit_thread_control(1 | (1 << 27));
        self.emit_wait_for_idle();
        self.emit_reg(gfx_reg::RB_BUFFER_CNTL, 0x0);
        self.emit_reg(gfx_reg::RB_CLEAR_TARGET, 0x1);
        self.emit_reg(gfx_reg::RB_MRT_GMEM_DIMENSION_0, rb_mrt_gmem_dim(bin_w, bin_h));
        self.emit_bin_size(bin_w, bin_h, 0);
        self.emit_skip_ib2_global(false);
        self.emit_set_visibility_override(true);
        self.emit_set_mode(0);

        self.emit_mrt0_state(rt, 0);

        for ty in 0..nbins_y {
            let y1 = ty * bin_h;
            let y2 = ((ty + 1) * bin_h).min(h) - 1;
            for tx in 0..nbins_x {
                let x1 = tx * bin_w;
                let x2 = ((tx + 1) * bin_w).min(w) - 1;
                self.emit_set_marker(marker::RM6_BIN_RENDER_START | marker::USES_GMEM);
                self.emit_window_offset(x1, y1);
                self.emit_viewport_and_scissors_dyn(x1, y1, x2, y2, default_vp, None);
                if let Some(rgba8) = rt.clear_color_rgba8 {
                    self.emit_blit_event_clear(rt, x1, y1, x2, y2, rgba8, 0);
                    self.emit_wait_for_idle();
                }
                let mut prev_pipe = None;
                for item in items {
                    self.emit_draw_item(item, x1, y1, x2, y2, w, h, 1, false, &mut prev_pipe);
                }
                self.emit_set_marker(marker::RM6_BIN_RESOLVE | marker::USES_GMEM);
                self.emit_gmem_resolve_store(rt, x1, y1, x2, y2, 0);
                self.emit_wait_for_idle();
                self.emit_set_marker(marker::RM6_BIN_RENDER_END);
            }
        }

        self.emit_flush_for_cpu_readback(true);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_emit_sysmem_and_gmem_render_pass() {
        let rt = GfxRenderTarget {
            width: 256,
            height: 256,
            pitch_bytes: 256 * 4,
            gpuaddr: 0x10_0000_0000,
            clear_color_rgba8: Some([51, 102, 204, 255]),
            ubwc: None,
            hw_fmt: fmt::FMT6_8_8_8_8_UNORM,
            swap: fmt::SWAP_WZYX,
            srgb: false,
        };
        let pipe = GfxPipelineState {
            vs_iova: 0x10_0010_0000,
            vs_instr_blocks_128b: 2,
            vs_full_regs: 8,
            vs_half_regs: 0,
            vs_constlen_vec4: 4,
            vs_vertex_id_regid: 0,
            vs_pos_regid: 4,
            vs_out_color_regid: 8,
            fs_iova: 0x10_0020_0000,
            fs_instr_blocks_128b: 1,
            fs_full_regs: 4,
            fs_half_regs: 0,
            fs_constlen_vec4: 4,
            fs_ij_persp_regid: 0,
            fs_frag_coord_regid: REGID_UNUSED,
            fs_face_regid: REGID_UNUSED,
            fs_out_color_regid: 4,
            num_varyings_scalar: 4,
            fs_flat_mask: 0,
            fs_has_color_out: true,
            fs_frag_depth_regid: a825_hw::REGID_UNUSED,
        };
        let draws = [GfxDrawCall {
            vertex_count: 3,
            instance_count: 1,
            first_vertex: 0,
            first_instance: 0,
        }];

        let mut cs_sys = CmdStream::new();
        cs_sys.emit_sysmem_render_pass(&rt, Some(&pipe), &draws);
        assert!(cs_sys.as_dwords().len() > 80);

        let mut cs_gmem = CmdStream::new();
        cs_gmem.emit_gmem_render_pass(&rt, Some(&pipe), &draws);
        assert!(cs_gmem.as_dwords().len() > 100);
        // Verify A8XX USES_GMEM marker 0x86 (RM6_BIN_RESOLVE | bit7) is emitted
        assert!(cs_gmem.as_dwords().contains(&(marker::RM6_BIN_RESOLVE | marker::USES_GMEM)));
    }

    #[test]
    fn test_ubwc5_and_dynamic_state_render_pass() {
        let u5 = a825_hw::gfx::compute_ubwc5_layout_32bpp(1280, 2772);
        let rt = GfxRenderTarget {
            width: 1280,
            height: 2772,
            pitch_bytes: u5.pixel_pitch,
            gpuaddr: 0x20_0000_0000,
            clear_color_rgba8: Some([12, 24, 36, 255]),
            ubwc: Some(UbwcLayout::from_ubwc5(&u5)),
            hw_fmt: fmt::FMT6_8_8_8_8_UNORM,
            swap: fmt::SWAP_WZYX,
            srgb: false,
        };
        let pipe = GfxPipelineState {
            vs_iova: 0x20_0100_0000,
            vs_instr_blocks_128b: 4,
            vs_full_regs: 8,
            vs_half_regs: 0,
            vs_constlen_vec4: 4,
            vs_vertex_id_regid: 0,
            vs_pos_regid: 4,
            vs_out_color_regid: 8,
            fs_iova: 0x20_0200_0000,
            fs_instr_blocks_128b: 1,
            fs_full_regs: 4,
            fs_half_regs: 0,
            fs_constlen_vec4: 4,
            fs_ij_persp_regid: 0,
            fs_frag_coord_regid: REGID_UNUSED,
            fs_face_regid: REGID_UNUSED,
            fs_out_color_regid: 4,
            num_varyings_scalar: 4,
            fs_flat_mask: 0,
            fs_has_color_out: true,
            fs_frag_depth_regid: a825_hw::REGID_UNUSED,
        };
        let draws = [GfxDrawCall {
            vertex_count: 3,
            instance_count: 1,
            first_vertex: 0,
            first_instance: 0,
        }];
        let vp = GfxViewport {
            x: 10.0,
            y: 20.0,
            width: 1260.0,
            height: 2732.0,
            min_depth: 0.0,
            max_depth: 1.0,
        };
        let sc = GfxScissor {
            x: 10,
            y: 20,
            width: 1260,
            height: 2732,
        };
        let vc = [1.0f32.to_bits(), 0.0f32.to_bits(), 0.5f32.to_bits(), 0];

        let mut cs = CmdStream::new();
        cs.emit_gmem_render_pass_with_state(&rt, Some(&pipe), &draws, Some(vp), Some(sc), Some(&vc));
        // UBWC 5.0 MRT0 buf info (0x0B30) and resolve buf info (0x1807)
        assert!(cs.as_dwords().contains(&0x0B30));
        assert!(cs.as_dwords().contains(&0x1807));
        // Flag buffer pitch word for 1280x2772 UBWC 5.0
        assert!(cs.as_dwords().contains(&rb_flag_buffer_pitch(u5.meta_pitch, u5.meta_size)));
        // Direct VS constants header (SB6_VS_SHADER=0x8, ST6_CONSTANTS=1, num_unit=1)
        let expected_hdr0 = load_state6::hdr0(
            0,
            load_state6::ST6_CONSTANTS,
            load_state6::SS6_DIRECT,
            load_state6::SB6_VS_SHADER,
            1,
        );
        assert!(cs.as_dwords().contains(&expected_hdr0));
    }
}
