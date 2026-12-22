//! Adreno Gen8 (`A8XX` / `gen8_6_0` / Adreno 825) Graphics registers,
//! PM4 opcodes, bitfield builders, GMEM 2.375 MiB tiling, and UBWC 5.0 layout.
//!
//! Every offset and bitfield is verified against Mesa 26.3 (`a6xx.xml`,
//! `adreno_pm4.xml`, `tu_cmd_buffer.cc`, `tu_pipeline.cc`, `tu_shader.cc`,
//! `tu_clear_blit.cc`, `fd6_layout.c`, `fd6_gmem_cache.h`).

#![allow(dead_code)]

use crate::{regid, ThreadSize, REGID_UNUSED};

/// Additional PM4 Type-7 opcodes used by A8XX Graphics pipelines.
pub mod gfx_pm4_op {
    pub const CP_THREAD_CONTROL: u32 = 0x17;
    pub const CP_SKIP_IB2_ENABLE_GLOBAL: u32 = 0x1d;
    pub const CP_DRAW_AUTO: u32 = 0x24;
    pub const CP_DRAW_INDIRECT_MULTI: u32 = 0x2a;
    pub const CP_BLIT: u32 = 0x2c;
    pub const CP_DRAW_INDX_OFFSET: u32 = 0x38;
    pub const CP_SET_DRAW_STATE: u32 = 0x43;
    pub const CP_SET_MODE: u32 = 0x63;
    pub const CP_SET_VISIBILITY_OVERRIDE: u32 = 0x64;
    pub const CP_SET_MARKER: u32 = 0x65;
}

/// `CP_SET_MARKER` (`0x65`) A8XX mode values (`MODE[6:0]`, `USES_GMEM` at bit 7!).
pub mod marker {
    pub const RM6_DIRECT_RENDER: u32 = 0x01;
    pub const RM6_BIN_VISIBILITY: u32 = 0x02;
    pub const RM6_BIN_RENDER_START: u32 = 0x04;
    pub const RM6_BIN_END_OF_DRAWS: u32 = 0x05;
    pub const RM6_BIN_RESOLVE: u32 = 0x06;
    pub const RM6_BIN_RENDER_END: u32 = 0x07;
    pub const RM6_COMPUTE: u32 = 0x08;
    pub const RM7_BIN_VISIBILITY_END: u32 = 0x0f;
    /// A8XX moved `USES_GMEM` from bit 4 to bit 7 (`0x80`).
    pub const USES_GMEM: u32 = 1 << 7;
}

/// `CP_EVENT_WRITE7` (`0x46`) A8XX GPU event IDs (`freedreno_gpu_event.h`).
pub mod gpu_event {
    pub const CCU_INVALIDATE_DEPTH: u32 = 0x18;
    pub const CCU_INVALIDATE_COLOR: u32 = 0x19;
    pub const CCU_RESOLVE_CLEAN: u32 = 0x1a;
    pub const CCH_FAST_CLEAR_CLEAN: u32 = 0x1b;
    pub const CCU_FLUSH_DEPTH: u32 = 0x1c;
    pub const CCU_FLUSH_COLOR: u32 = 0x1d;
    pub const CCU_RESOLVE: u32 = 0x1e;
    pub const CCU_CLEAN_DEPTH: u32 = 0x20;
    pub const CCU_CLEAN_COLOR: u32 = 0x21;
    pub const LRZ_FLIP_BUFFER: u32 = 0x24;
    pub const LRZ_CLEAR: u32 = 0x25;
    pub const LRZ_CACHE_FLUSH: u32 = 0x26;
    pub const LRZ_CACHE_INVALIDATE: u32 = 0x28;
    pub const VSC_BINNING_START: u32 = 0x2c;
    pub const VSC_BINNING_END: u32 = 0x2d;
    pub const CACHE_CLEAN: u32 = 0x31;
    pub const CACHE_FLUSH7: u32 = 0x32;
    pub const CACHE_INVALIDATE: u32 = 0x33; // CACHE_INVALIDATE7 (fixed from 0x32)
}

/// Color, depth, vertex & compressed surface format constants (Mesa 26.3 `a6xx_enums.xml`).
pub mod fmt {
    pub const FMT6_8_UNORM: u32 = 0x03;
    pub const FMT6_8_8_UNORM: u32 = 0x0f;
    pub const FMT6_16_FLOAT: u32 = 0x17;
    pub const FMT6_8_8_8_8_UNORM: u32 = 0x30;
    pub const FMT6_8_8_8_8_SNORM: u32 = 0x32;
    pub const FMT6_10_10_10_2_UNORM: u32 = 0x36;
    pub const FMT6_10_10_10_2_UINT: u32 = 0x3a;
    pub const FMT6_11_11_10_FLOAT: u32 = 0x42;
    pub const FMT6_16_16_FLOAT: u32 = 0x45;
    pub const FMT6_32_FLOAT: u32 = 0x4a;
    pub const FMT6_Z32_FLOAT: u32 = 0x4a;
    pub const FMT6_16_16_16_16_FLOAT: u32 = 0x62;
    pub const FMT6_32_32_FLOAT: u32 = 0x67;
    pub const FMT6_32_32_32_FLOAT: u32 = 0x74;
    pub const FMT6_32_32_32_32_FLOAT: u32 = 0x82;
    pub const FMT6_Z24_UNORM_S8_UINT: u32 = 0xa0;
    pub const FMT6_ETC2_RGB8: u32 = 0xb0;
    pub const FMT6_ETC2_RGBA8: u32 = 0xb1;
    pub const FMT6_ETC2_RGB8A1: u32 = 0xb2;
    pub const FMT6_DXT1: u32 = 0xb3;
    pub const FMT6_DXT3: u32 = 0xb4;
    pub const FMT6_DXT5: u32 = 0xb5;
    pub const FMT6_BC7: u32 = 0xc0;
    pub const FMT6_ASTC_4X4: u32 = 0xc1;
    pub const FMT6_ASTC_5X4: u32 = 0xc2;
    pub const FMT6_ASTC_5X5: u32 = 0xc3;
    pub const FMT6_ASTC_6X5: u32 = 0xc4;
    pub const FMT6_ASTC_6X6: u32 = 0xc5;
    pub const FMT6_ASTC_8X5: u32 = 0xc6;
    pub const FMT6_ASTC_8X6: u32 = 0xc7;
    pub const FMT6_ASTC_8X8: u32 = 0xc8;
    pub const FMT6_ASTC_10X5: u32 = 0xc9;
    pub const FMT6_ASTC_10X6: u32 = 0xca;
    pub const FMT6_ASTC_10X8: u32 = 0xcb;
    pub const FMT6_ASTC_10X10: u32 = 0xcc;
    pub const FMT6_ASTC_12X10: u32 = 0xcd;
    pub const FMT6_ASTC_12X12: u32 = 0xce;

    pub const TILE6_LINEAR: u32 = 0;
    pub const TILE6_2: u32 = 2; // GMEM tile mode
    pub const TILE6_3: u32 = 3; // Macrotiled / UBWC 5.0
    pub const SWAP_WZYX: u32 = 0;
    pub const SWAP_ZWXY: u32 = 1;
    pub const SWAP_XYZW: u32 = 2;
    pub const SWAP_YXWZ: u32 = 3;
    pub const POLY_TRIANGLES: u32 = 3;
    pub const DI_PT_POINTLIST: u32 = 1;
    pub const DI_PT_LINELIST: u32 = 2;
    pub const DI_PT_LINESTRIP: u32 = 3;
    pub const DI_PT_TRILIST: u32 = 4;
    pub const DI_PT_TRISTRIP: u32 = 6;
    pub const DI_SRC_SEL_DMA: u32 = 0;
    pub const DI_SRC_SEL_AUTO_INDEX: u32 = 2;
    pub const INDEX_SIZE_8_BIT: u32 = 0;
    pub const INDEX_SIZE_16_BIT: u32 = 1;
    pub const INDEX_SIZE_32_BIT: u32 = 2;
    pub const BLIT_OP_SCALE: u32 = 3;
    pub const BLIT_EVENT_STORE: u32 = 0;
    pub const BLIT_EVENT_CLEAR: u32 = 2;
    pub const INDIRECT_OP_NORMAL: u32 = 2;
    pub const INDIRECT_OP_INDEXED: u32 = 4;
    pub const INDIRECT_OP_INDIRECT_COUNT: u32 = 6;
    pub const INDIRECT_OP_INDIRECT_COUNT_INDEXED: u32 = 7;
}

/// Verified A8XX hardware format descriptor for `VkFormat` mapping.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct A8xFormatInfo {
    pub hw_fmt: u32,
    pub swap: u32,
    pub cpp: u32,
    pub block_w: u32,
    pub block_h: u32,
    pub srgb: bool,
    pub is_depth: bool,
    pub is_stencil: bool,
    pub is_compressed: bool,
    pub ubwc_capable: bool,
}

const fn unc(hw_fmt: u32, swap: u32, cpp: u32, srgb: bool, ubwc: bool) -> A8xFormatInfo {
    A8xFormatInfo { hw_fmt, swap, cpp, block_w: 1, block_h: 1, srgb, is_depth: false, is_stencil: false, is_compressed: false, ubwc_capable: ubwc }
}
const fn dep(hw_fmt: u32, cpp: u32, stencil: bool) -> A8xFormatInfo {
    A8xFormatInfo { hw_fmt, swap: fmt::SWAP_WZYX, cpp, block_w: 1, block_h: 1, srgb: false, is_depth: true, is_stencil: stencil, is_compressed: false, ubwc_capable: true }
}
const fn cmp(hw_fmt: u32, bpb: u32, bw: u32, bh: u32, srgb: bool) -> A8xFormatInfo {
    A8xFormatInfo { hw_fmt, swap: fmt::SWAP_WZYX, cpp: bpb, block_w: bw, block_h: bh, srgb, is_depth: false, is_stencil: false, is_compressed: true, ubwc_capable: false }
}

/// Map standard `VkFormat` enum values to Adreno 825 (`A8XX`) hardware format info.
pub const fn vk_format_to_a8x(vk_format: u32) -> Option<A8xFormatInfo> {
    match vk_format {
        9 => Some(unc(fmt::FMT6_8_UNORM, fmt::SWAP_WZYX, 1, false, false)),
        16 => Some(unc(fmt::FMT6_8_8_UNORM, fmt::SWAP_WZYX, 2, false, false)),
        37 => Some(unc(fmt::FMT6_8_8_8_8_UNORM, fmt::SWAP_WZYX, 4, false, true)),
        38 => Some(unc(fmt::FMT6_8_8_8_8_SNORM, fmt::SWAP_WZYX, 4, false, false)),
        43 => Some(unc(fmt::FMT6_8_8_8_8_UNORM, fmt::SWAP_WZYX, 4, true, true)),
        44 => Some(unc(fmt::FMT6_8_8_8_8_UNORM, fmt::SWAP_XYZW, 4, false, true)),
        50 => Some(unc(fmt::FMT6_8_8_8_8_UNORM, fmt::SWAP_XYZW, 4, true, true)),
        64 => Some(unc(fmt::FMT6_10_10_10_2_UNORM, fmt::SWAP_WZYX, 4, false, true)),
        76 => Some(unc(fmt::FMT6_16_FLOAT, fmt::SWAP_WZYX, 2, false, false)),
        83 => Some(unc(fmt::FMT6_16_16_FLOAT, fmt::SWAP_WZYX, 4, false, false)),
        97 => Some(unc(fmt::FMT6_16_16_16_16_FLOAT, fmt::SWAP_WZYX, 8, false, true)),
        100 => Some(unc(fmt::FMT6_32_FLOAT, fmt::SWAP_WZYX, 4, false, false)),
        103 => Some(unc(fmt::FMT6_32_32_FLOAT, fmt::SWAP_WZYX, 8, false, false)),
        106 => Some(unc(fmt::FMT6_32_32_32_FLOAT, fmt::SWAP_WZYX, 12, false, false)),
        109 => Some(unc(fmt::FMT6_32_32_32_32_FLOAT, fmt::SWAP_WZYX, 16, false, false)),
        122 => Some(unc(fmt::FMT6_11_11_10_FLOAT, fmt::SWAP_WZYX, 4, false, true)),
        124 => Some(dep(0x15, 2, false)),
        126 => Some(dep(fmt::FMT6_Z32_FLOAT, 4, false)),
        129 => Some(dep(fmt::FMT6_Z24_UNORM_S8_UINT, 4, true)),
        130 => Some(dep(fmt::FMT6_Z32_FLOAT, 8, true)),
        // BC1/2/3/7
        131 => Some(cmp(fmt::FMT6_DXT1, 8, 4, 4, false)),
        132 => Some(cmp(fmt::FMT6_DXT1, 8, 4, 4, true)),
        133 => Some(cmp(fmt::FMT6_DXT1, 8, 4, 4, false)),
        134 => Some(cmp(fmt::FMT6_DXT1, 8, 4, 4, true)),
        135 => Some(cmp(fmt::FMT6_DXT3, 16, 4, 4, false)),
        136 => Some(cmp(fmt::FMT6_DXT3, 16, 4, 4, true)),
        137 => Some(cmp(fmt::FMT6_DXT5, 16, 4, 4, false)),
        138 => Some(cmp(fmt::FMT6_DXT5, 16, 4, 4, true)),
        145 => Some(cmp(fmt::FMT6_BC7, 16, 4, 4, false)),
        146 => Some(cmp(fmt::FMT6_BC7, 16, 4, 4, true)),
        // ETC2
        147 => Some(cmp(fmt::FMT6_ETC2_RGB8, 8, 4, 4, false)),
        148 => Some(cmp(fmt::FMT6_ETC2_RGB8, 8, 4, 4, true)),
        149 => Some(cmp(fmt::FMT6_ETC2_RGB8A1, 8, 4, 4, false)),
        150 => Some(cmp(fmt::FMT6_ETC2_RGB8A1, 8, 4, 4, true)),
        151 => Some(cmp(fmt::FMT6_ETC2_RGBA8, 16, 4, 4, false)),
        152 => Some(cmp(fmt::FMT6_ETC2_RGBA8, 16, 4, 4, true)),
        // ASTC (UNORM + SRGB)
        157 => Some(cmp(fmt::FMT6_ASTC_4X4, 16, 4, 4, false)),
        158 => Some(cmp(fmt::FMT6_ASTC_4X4, 16, 4, 4, true)),
        159 => Some(cmp(fmt::FMT6_ASTC_5X4, 16, 5, 4, false)),
        160 => Some(cmp(fmt::FMT6_ASTC_5X4, 16, 5, 4, true)),
        161 => Some(cmp(fmt::FMT6_ASTC_5X5, 16, 5, 5, false)),
        162 => Some(cmp(fmt::FMT6_ASTC_5X5, 16, 5, 5, true)),
        163 => Some(cmp(fmt::FMT6_ASTC_6X5, 16, 6, 5, false)),
        164 => Some(cmp(fmt::FMT6_ASTC_6X5, 16, 6, 5, true)),
        165 => Some(cmp(fmt::FMT6_ASTC_6X6, 16, 6, 6, false)),
        166 => Some(cmp(fmt::FMT6_ASTC_6X6, 16, 6, 6, true)),
        167 => Some(cmp(fmt::FMT6_ASTC_8X5, 16, 8, 5, false)),
        168 => Some(cmp(fmt::FMT6_ASTC_8X5, 16, 8, 5, true)),
        169 => Some(cmp(fmt::FMT6_ASTC_8X6, 16, 8, 6, false)),
        170 => Some(cmp(fmt::FMT6_ASTC_8X6, 16, 8, 6, true)),
        171 => Some(cmp(fmt::FMT6_ASTC_8X8, 16, 8, 8, false)),
        172 => Some(cmp(fmt::FMT6_ASTC_8X8, 16, 8, 8, true)),
        173 => Some(cmp(fmt::FMT6_ASTC_10X5, 16, 10, 5, false)),
        174 => Some(cmp(fmt::FMT6_ASTC_10X5, 16, 10, 5, true)),
        175 => Some(cmp(fmt::FMT6_ASTC_10X6, 16, 10, 6, false)),
        176 => Some(cmp(fmt::FMT6_ASTC_10X6, 16, 10, 6, true)),
        177 => Some(cmp(fmt::FMT6_ASTC_10X8, 16, 10, 8, false)),
        178 => Some(cmp(fmt::FMT6_ASTC_10X8, 16, 10, 8, true)),
        179 => Some(cmp(fmt::FMT6_ASTC_10X10, 16, 10, 10, false)),
        180 => Some(cmp(fmt::FMT6_ASTC_10X10, 16, 10, 10, true)),
        181 => Some(cmp(fmt::FMT6_ASTC_12X10, 16, 12, 10, false)),
        182 => Some(cmp(fmt::FMT6_ASTC_12X10, 16, 12, 10, true)),
        183 => Some(cmp(fmt::FMT6_ASTC_12X12, 16, 12, 12, false)),
        184 => Some(cmp(fmt::FMT6_ASTC_12X12, 16, 12, 12, true)),
        _ => None,
    }
}

/// Adreno Gen8 (`A8XX`) Graphics register offsets (dword offsets).
/// NOTE: Never write KMD-blocked regs (`RB_DBG_ECO_CNTL`, `RB_RBP_CNTL`, `RB_UNKNOWN_8E09`).
pub mod gfx_reg {
    // --- GRAS (A8XX remapped offsets!) ---
    pub const GRAS_CL_INTERP_CNTL: u32 = 0x8080;
    pub const GRAS_SU_DEPTH_CNTL: u32 = 0x8086;
    pub const GRAS_SU_STENCIL_CNTL: u32 = 0x8087;
    pub const GRAS_SU_RENDER_CNTL: u32 = 0x8088;
    pub const GRAS_SU_DEPTH_PLANE_CNTL: u32 = 0x8089;
    pub const GRAS_SU_DEPTH_BUFFER_INFO: u32 = 0x808d;
    pub const GRAS_CL_VIEWPORT_ZCLAMP_MIN_0: u32 = 0x80c0;
    pub const GRAS_CL_VIEWPORT_ZCLAMP_MAX_0: u32 = 0x80c1;
    pub const GRAS_LRZ_CB_CNTL: u32 = 0x8101;
    pub const GRAS_LRZ_PS_INPUT_CNTL: u32 = 0x8102;
    pub const GRAS_LRZ_BUFFER_BASE_LO: u32 = 0x8104;
    pub const GRAS_LRZ_BUFFER_BASE_HI: u32 = 0x8105;
    pub const GRAS_LRZ_FAST_CLEAR_BUFFER_BASE_LO: u32 = 0x8106;
    pub const GRAS_LRZ_FAST_CLEAR_BUFFER_BASE_HI: u32 = 0x8107;
    pub const GRAS_LRZ_BUFFER_PITCH: u32 = 0x8108;
    pub const GRAS_LRZ_PS_SAMPLEFREQ_CNTL: u32 = 0x8109;
    pub const GRAS_LRZ_CNTL2: u32 = 0x810b;
    pub const GRAS_LRZ_DEPTH_CLEAR: u32 = 0x810d;
    pub const GRAS_LRZ_BUFFER_STRIDE: u32 = 0x810e;
    pub const GRAS_LRZ_DEPTH_BUFFER_INFO: u32 = 0x810f;
    pub const GRAS_LRZ_BUFFER_SLICE_PITCH: u32 = 0x8110;
    pub const GRAS_CL_CNTL: u32 = 0x8200;
    pub const GRAS_CL_VS_CLIP_CULL_DISTANCE: u32 = 0x8201;
    pub const GRAS_CL_GUARDBAND_CLIP_ADJ: u32 = 0x8205;
    pub const GRAS_VRS_CONFIG: u32 = 0x8208;
    pub const GRAS_SU_CNTL: u32 = 0x8209;
    pub const GRAS_SU_STEREO_CNTL: u32 = 0x820c;
    pub const GRAS_RAST_CNTL: u32 = 0x8211;
    pub const GRAS_LRZ_CNTL: u32 = 0x8212;
    pub const GRAS_MODE_CNTL: u32 = 0x8213;
    pub const GRAS_SC_CNTL: u32 = 0x8230;
    pub const GRAS_SC_BIN_CNTL: u32 = 0x8231;
    pub const GRAS_SC_RAS_MSAA_CNTL: u32 = 0x8232;
    pub const GRAS_SC_DEST_MSAA_CNTL: u32 = 0x8233;
    pub const GRAS_SC_SCREEN_SCISSOR_CNTL: u32 = 0x8234;
    pub const GRAS_SC_WINDOW_SCISSOR_TL: u32 = 0x8235;
    pub const GRAS_SC_WINDOW_SCISSOR_BR: u32 = 0x8236;
    pub const GRAS_SC_SCREEN_SCISSOR_TL_0: u32 = 0x8240;
    pub const GRAS_SC_SCREEN_SCISSOR_BR_0: u32 = 0x8241;
    pub const GRAS_SC_VIEWPORT_SCISSOR_TL_0: u32 = 0x8270;
    pub const GRAS_SC_VIEWPORT_SCISSOR_BR_0: u32 = 0x8271;
    pub const GRAS_CL_VIEWPORT_0_XOFFSET: u32 = 0x82d0; // 6 floats: XOFF, XSCALE, YOFF, YSCALE, ZOFF, ZSCALE
    pub const GRAS_A2D_BLT_CNTL: u32 = 0x8500;
    pub const GRAS_A2D_SRC_XMIN: u32 = 0x8501;
    pub const GRAS_A2D_SRC_XMAX: u32 = 0x8502;
    pub const GRAS_A2D_SRC_YMIN: u32 = 0x8503;
    pub const GRAS_A2D_SRC_YMAX: u32 = 0x8504;
    pub const GRAS_A2D_DEST_TL: u32 = 0x8505; // Fixed from 0x8504 (Mesa A8XX)
    pub const GRAS_A2D_DEST_BR: u32 = 0x8506; // Fixed from 0x8505 (Mesa A8XX)

    // --- RB (Render Backend, A8XX) ---
    pub const RB_CNTL: u32 = 0x8800;
    pub const RB_RENDER_CNTL: u32 = 0x8801;
    pub const RB_RAS_MSAA_CNTL: u32 = 0x8802;
    pub const RB_DEST_MSAA_CNTL: u32 = 0x8803;
    pub const RB_INTERP_CNTL: u32 = 0x8809;
    pub const RB_PS_INPUT_CNTL: u32 = 0x880a;
    pub const RB_PS_OUTPUT_CNTL: u32 = 0x880b;
    pub const RB_PS_MRT_CNTL: u32 = 0x880c;
    pub const RB_PS_OUTPUT_MASK: u32 = 0x880d;
    pub const RB_DITHER_CNTL: u32 = 0x880e;
    pub const RB_SRGB_CNTL: u32 = 0x880f;
    pub const RB_PS_SAMPLEFREQ_CNTL: u32 = 0x8810;
    pub const RB_MODE_CNTL: u32 = 0x8811;
    pub const RB_BUFFER_CNTL: u32 = 0x8812;
    pub const RB_PS_CNTL: u32 = 0x881f; // A8XX new
    // MRT0 (stride = 8)
    pub const RB_MRT_0_CONTROL: u32 = 0x8820;
    pub const RB_MRT_0_BLEND_CONTROL: u32 = 0x8821;
    pub const RB_MRT_0_BUF_INFO: u32 = 0x8822;
    pub const RB_MRT_0_PITCH: u32 = 0x8823;
    pub const RB_MRT_0_ARRAY_PITCH: u32 = 0x8824;
    pub const RB_MRT_0_BASE_LO: u32 = 0x8825;
    pub const RB_MRT_0_BASE_HI: u32 = 0x8826;
    pub const RB_MRT_0_BASE_GMEM: u32 = 0x8827;
    pub const RB_BLEND_CONSTANT_RED_FP32: u32 = 0x8860;
    pub const RB_BLEND_CONSTANT_GREEN_FP32: u32 = 0x8861;
    pub const RB_BLEND_CONSTANT_BLUE_FP32: u32 = 0x8862;
    pub const RB_BLEND_CONSTANT_ALPHA_FP32: u32 = 0x8863;
    pub const RB_ALPHA_TEST_CNTL: u32 = 0x8864;
    pub const RB_BLEND_CNTL: u32 = 0x8865;
    pub const RB_LB_PARAM_LIMIT: u32 = 0x8866; // A8XX new
    pub const RB_DEPTH_PLANE_CNTL: u32 = 0x8870;
    pub const RB_DEPTH_CNTL: u32 = 0x8871;
    pub const RB_DEPTH_BUFFER_INFO: u32 = 0x8872;
    pub const RB_STENCIL_BUFFER_INFO: u32 = 0x8881;
    pub const RB_DEPTH_BUFFER_PITCH: u32 = 0x8873;
    pub const RB_DEPTH_BUFFER_ARRAY_PITCH: u32 = 0x8874;
    pub const RB_DEPTH_BUFFER_BASE_LO: u32 = 0x8875;
    pub const RB_DEPTH_BUFFER_BASE_HI: u32 = 0x8876;
    pub const RB_DEPTH_BUFFER_BASE_GMEM: u32 = 0x8877;
    pub const RB_DEPTH_BOUND_MIN: u32 = 0x8878;
    pub const RB_DEPTH_BOUND_MAX: u32 = 0x8879;
    pub const RB_STENCIL_CNTL: u32 = 0x8880;
    pub const RB_STENCIL_REF_CNTL: u32 = 0x8887;
    pub const RB_STENCIL_MASK: u32 = 0x8888;
    pub const RB_STENCIL_WRITE_MASK: u32 = 0x8889;
    pub const RB_WINDOW_OFFSET: u32 = 0x8890;
    pub const RB_SAMPLE_COUNTER_CNTL: u32 = 0x8891;
    pub const RB_LRZ_CNTL: u32 = 0x8898;
    pub const RB_LRZ_CNTL2: u32 = 0x8899;
    pub const RB_VIEWPORT_ZCLAMP_MIN_0: u32 = 0x88b0; // A8XX array[16]
    pub const RB_VIEWPORT_ZCLAMP_MAX_0: u32 = 0x88c0; // A8XX array[16]
    pub const RB_RESOLVE_CNTL_0: u32 = 0x88d0;
    pub const RB_RESOLVE_CNTL_1: u32 = 0x88d1;
    pub const RB_RESOLVE_CNTL_2: u32 = 0x88d2;
    pub const RB_RESOLVE_CNTL_3: u32 = 0x88d3;
    pub const RB_RESOLVE_WINDOW_OFFSET: u32 = 0x88d4;
    pub const RB_RESOLVE_GMEM_BUFFER_INFO: u32 = 0x88d5;
    pub const RB_RESOLVE_GMEM_BUFFER_BASE: u32 = 0x88d6;
    pub const RB_RESOLVE_SYSTEM_BUFFER_INFO: u32 = 0x88d7;
    pub const RB_RESOLVE_SYSTEM_BUFFER_BASE_LO: u32 = 0x88d8;
    pub const RB_RESOLVE_SYSTEM_BUFFER_BASE_HI: u32 = 0x88d9;
    pub const RB_RESOLVE_SYSTEM_BUFFER_PITCH: u32 = 0x88da;
    pub const RB_RESOLVE_SYSTEM_BUFFER_ARRAY_PITCH: u32 = 0x88db;
    pub const RB_RESOLVE_SYSTEM_FLAG_BUFFER_BASE_LO: u32 = 0x88dc;
    pub const RB_RESOLVE_SYSTEM_FLAG_BUFFER_BASE_HI: u32 = 0x88dd;
    pub const RB_RESOLVE_SYSTEM_FLAG_BUFFER_PITCH: u32 = 0x88de;
    pub const RB_RESOLVE_CLEAR_COLOR_DW0: u32 = 0x88df;
    pub const RB_RESOLVE_OPERATION: u32 = 0x88e3;
    pub const RB_CLEAR_TARGET: u32 = 0x88e4;
    pub const RB_CCU_CACHE_CNTL: u32 = 0x88e5;
    pub const RB_RESOLVE_GMEM_BUFFER_CNTL: u32 = 0x88e6; // A8XX new
    pub const RB_RESOLVE_CNTL_4: u32 = 0x88f0;
    pub const RB_RESOLVE_CNTL_5: u32 = 0x88f1;
    pub const RB_VRS_CONFIG: u32 = 0x88f4;
    pub const RB_COLOR_FLAG_BUFFER_0_BASE_LO: u32 = 0x8903;
    pub const RB_COLOR_FLAG_BUFFER_0_BASE_HI: u32 = 0x8904;
    pub const RB_COLOR_FLAG_BUFFER_0_PITCH: u32 = 0x8905;
    pub const RB_MRT_GMEM_DIMENSION_0: u32 = 0x8930; // A8XX new
    // RB A2D
    pub const RB_A2D_BLT_CNTL: u32 = 0x8c00;
    pub const RB_A2D_PIXEL_CNTL: u32 = 0x8c01;
    pub const RB_A2D_DEST_BUFFER_INFO: u32 = 0x8c17;
    pub const RB_A2D_DEST_BUFFER_BASE_LO: u32 = 0x8c18;
    pub const RB_A2D_DEST_BUFFER_BASE_HI: u32 = 0x8c19;
    pub const RB_A2D_DEST_BUFFER_PITCH: u32 = 0x8c1a;
    pub const RB_A2D_CLEAR_COLOR_DW0: u32 = 0x8c2c;

    // --- VPC (A8XX remapped offsets!) ---
    pub const VPC_VARYING_INTERP_MODE_0: u32 = 0x9240; // 8 regs
    pub const VPC_VARYING_REPLACE_MODE_0: u32 = 0x9248; // 8 regs
    pub const VPC_VARYING_LM_TRANSFER_CNTL_0: u32 = 0x9252; // 4 regs
    pub const VPC_VS_CNTL: u32 = 0x9300;
    pub const VPC_GS_CNTL: u32 = 0x9301;
    pub const VPC_DS_CNTL: u32 = 0x9302;
    pub const VPC_PS_CNTL: u32 = 0x9303;
    pub const VPC_SO_OVERRIDE: u32 = 0x9305;
    pub const VPC_PS_RAST_CNTL: u32 = 0x9306;
    pub const VPC_VS_CLIP_CULL_CNTL: u32 = 0x9307;
    pub const VPC_VS_SIV_CNTL: u32 = 0x930a;
    pub const VPC_RAST_STREAM_CNTL: u32 = 0x930d;
    pub const VPC_RAST_CNTL: u32 = 0x930e;
    pub const VPC_PC_CNTL: u32 = 0x930f;
    pub const VPC_REPLACE_MODE_CNTL: u32 = 0x9310;
    pub const VPC_ROTATION_CNTL: u32 = 0x9312;
    pub const VPC_ATTR_BUF_GMEM_SIZE: u32 = 0x9314;
    pub const VPC_ATTR_BUF_GMEM_BASE: u32 = 0x9315;
    pub const VPC_POS_BUF_GMEM_SIZE: u32 = 0x9316;
    pub const VPC_POS_BUF_GMEM_BASE: u32 = 0x9317;
    pub const VPC_BV_POS_BUF_GMEM_SIZE: u32 = 0x9318;
    pub const VPC_BV_POS_BUF_GMEM_BASE: u32 = 0x9319;
    pub const VPC_STEREO_RENDERING_CNTL: u32 = 0x931a;

    // --- PC (Primitive Controller, A8XX remapped!) ---
    pub const PC_UNKNOWN_980B: u32 = 0x980b;
    pub const PC_DGEN_RAST_CNTL: u32 = 0x9812;
    pub const PC_MODE_CNTL: u32 = 0x9b00;
    pub const PC_CNTL: u32 = 0x9b01;
    pub const PC_VS_CNTL: u32 = 0x9b02;
    pub const PC_GS_CNTL: u32 = 0x9b03;
    pub const PC_HS_CNTL: u32 = 0x9b04;
    pub const PC_DS_CNTL: u32 = 0x9b05;
    pub const PC_PS_CNTL: u32 = 0x9b06;
    pub const PC_STEREO_RENDERING_CNTL: u32 = 0x9b09;
    pub const PC_VS_INPUT_CNTL: u32 = 0x9b0c; // A8XX mandatory!
    pub const PC_STEREO_RENDERING_VIEWMASK: u32 = 0x9b0d;
    pub const PC_RESTART_INDEX: u32 = 0x9b15;
    pub const PC_ATTR_BUF_GMEM_SIZE: u32 = 0x9b16;
    pub const PC_POS_BUF_GMEM_SIZE: u32 = 0x9b17;
    pub const PC_BV_POS_BUF_GMEM_SIZE: u32 = 0x9b18;

    // --- VFD (Vertex Fetch Decoder) ---
    pub const VFD_CNTL_0: u32 = 0xa000;
    pub const VFD_CNTL_1: u32 = 0xa001;
    pub const VFD_CNTL_2: u32 = 0xa002;
    pub const VFD_CNTL_3: u32 = 0xa003;
    pub const VFD_CNTL_4: u32 = 0xa004;
    pub const VFD_CNTL_5: u32 = 0xa005;
    pub const VFD_CNTL_6: u32 = 0xa006;
    pub const VFD_RENDER_MODE: u32 = 0xa007;
    pub const VFD_STEREO_RENDERING_CNTL: u32 = 0xa008;
    pub const VFD_MODE_CNTL: u32 = 0xa009;
    pub const VFD_INDEX_OFFSET: u32 = 0xa00e;
    pub const VFD_INSTANCE_START_OFFSET: u32 = 0xa00f;
    pub const VFD_VERTEX_BUFFER_0_BASE_LO: u32 = 0xa010;
    pub const VFD_FETCH_INSTR_0: u32 = 0xa090;
    pub const VFD_DEST_CNTL_0: u32 = 0xa0d0;

    // --- SP Vertex Shader (VS) ---
    pub const SP_VS_CNTL_0: u32 = 0xa800;
    pub const SP_VS_OUTPUT_CNTL: u32 = 0xa802;
    pub const SP_VS_OUTPUT_REG_0: u32 = 0xa803;
    pub const SP_VS_VPC_DEST_REG_0: u32 = 0xa813;
    pub const SP_VS_PROGRAM_COUNTER_OFFSET: u32 = 0xa81b;
    pub const SP_VS_BASE_LO: u32 = 0xa81c;
    pub const SP_VS_BASE_HI: u32 = 0xa81d;
    pub const SP_VS_PVT_MEM_PARAM: u32 = 0xa81e;
    pub const SP_VS_PVT_MEM_BASE_LO: u32 = 0xa81f;
    pub const SP_VS_PVT_MEM_BASE_HI: u32 = 0xa820;
    pub const SP_VS_PVT_MEM_SIZE: u32 = 0xa821;
    pub const SP_VS_CONFIG: u32 = 0xa823;
    pub const SP_VS_INSTR_SIZE: u32 = 0xa824;
    pub const SP_VS_PVT_MEM_STACK_OFFSET: u32 = 0xa825;
    pub const SP_VS_CONST_CONFIG: u32 = 0xa827;
    pub const SP_VS_VGS_CNTL: u32 = 0xa82d;
    // Unused HS / DS / GS stages
    pub const SP_HS_CONFIG: u32 = 0xa83b;
    pub const SP_HS_CONST_CONFIG: u32 = 0xa83f;
    pub const SP_DS_CONFIG: u32 = 0xa863;
    pub const SP_DS_CONST_CONFIG: u32 = 0xa867;
    pub const SP_GS_CONFIG: u32 = 0xa894;
    pub const SP_GS_CONST_CONFIG: u32 = 0xa898;

    // --- SP Fragment Shader (PS / FS) ---
    pub const SP_PS_CNTL_0: u32 = 0xa980;
    pub const SP_PS_PROGRAM_COUNTER_OFFSET: u32 = 0xa982;
    pub const SP_PS_BASE_LO: u32 = 0xa983;
    pub const SP_PS_BASE_HI: u32 = 0xa984;
    pub const SP_PS_PVT_MEM_PARAM: u32 = 0xa985;
    pub const SP_PS_PVT_MEM_BASE_LO: u32 = 0xa986;
    pub const SP_PS_PVT_MEM_BASE_HI: u32 = 0xa987;
    pub const SP_PS_PVT_MEM_SIZE: u32 = 0xa988;
    pub const SP_BLEND_CNTL: u32 = 0xa989;
    pub const SP_SRGB_CNTL: u32 = 0xa98a;
    pub const SP_PS_OUTPUT_MASK: u32 = 0xa98b;
    pub const SP_PS_OUTPUT_CNTL: u32 = 0xa98c;
    pub const SP_PS_MRT_CNTL: u32 = 0xa98d;
    pub const SP_PS_OUTPUT_REG_0: u32 = 0xa98e;
    pub const SP_PS_MRT_0: u32 = 0xa996;
    pub const SP_PS_INITIAL_TEX_LOAD_CNTL: u32 = 0xa99e;
    pub const SP_PS_PVT_MEM_STACK_OFFSET: u32 = 0xa9a9;
    pub const SP_RENDER_CNTL: u32 = 0xa9aa;
    pub const SP_DITHER_CNTL: u32 = 0xa9ac;
    pub const SP_VRS_CONFIG: u32 = 0xa9ad;
    pub const SP_PS_CNTL_1: u32 = 0xa9ae;
    pub const SP_A2D_OUTPUT_INFO: u32 = 0xa9bf;
    pub const SP_PS_WAVE_CNTL: u32 = 0xa9c6;
    pub const SP_LB_PARAM_LIMIT: u32 = 0xa9c7;
    pub const SP_REG_PROG_ID_0: u32 = 0xa9c8;
    pub const SP_REG_PROG_ID_1: u32 = 0xa9c9;
    pub const SP_REG_PROG_ID_2: u32 = 0xa9ca;
    pub const SP_REG_PROG_ID_3: u32 = 0xa9cb;
    pub const SP_PS_VGS_CNTL: u32 = 0xaa01;
    pub const SP_PS_OUTPUT_CONST_CNTL: u32 = 0xaa02;
    pub const SP_PS_OUTPUT_CONST_MASK: u32 = 0xaa03;
    pub const SP_MRT_BLEND_CNTL_0: u32 = 0xaa04; // A8XX array[8]
    pub const SP_ALPHA_TEST_CNTL: u32 = 0xaa0c;
    pub const SP_MODE_CNTL: u32 = 0xab00;
    pub const SP_HLSQ_MODE_CNTL: u32 = 0xab02;
    pub const SP_PS_CONST_CONFIG: u32 = 0xab03;
    pub const SP_PS_CONFIG: u32 = 0xab04;
    pub const SP_PS_INSTR_SIZE: u32 = 0xab05;
    pub const SP_BIN_SIZE: u32 = 0xab06; // A8XX new
    pub const SP_WINDOW_OFFSET: u32 = 0xab07; // A8XX moved from 0xab21
    pub const SP_GFX_USIZE: u32 = 0xab09;
    pub const SP_GFX_BINDLESS_BASE_0: u32 = 0xab0a; // 8 slots, stride 2
    pub const SP_SHARED_CONSTANT_GFX: u32 = 0xab30; // 128 dwords / 512B A8XX push constants
    pub const SP_NC_MODE_CNTL_2: u32 = 0xae04;

    // --- TPL1 (Texture/A2D, A8XX) ---
    pub const TPL1_PS_ROTATION_CNTL: u32 = 0xb182;
    pub const TPL1_A2D_SRC_TEXTURE_INFO: u32 = 0xb2c0;
    pub const TPL1_A2D_SRC_TEXTURE_SIZE: u32 = 0xb2c1;
    pub const TPL1_A2D_SRC_TEXTURE_BASE_LO: u32 = 0xb2c2;
    pub const TPL1_A2D_SRC_TEXTURE_BASE_HI: u32 = 0xb2c3;
    pub const TPL1_A2D_SRC_TEXTURE_PITCH: u32 = 0xb2c4;
    pub const TPL1_A2D_WINDOW_OFFSET: u32 = 0xb2d1;
    pub const TPL1_A2D_BLT_CNTL: u32 = 0xb2d2;
    pub const TPL1_GFX_BORDER_COLOR_BASE_LO: u32 = 0xb302;
    pub const TPL1_GFX_BORDER_COLOR_BASE_HI: u32 = 0xb303;
    pub const TPL1_BIN_SIZE: u32 = 0xb304; // A8XX new
    pub const TPL1_WINDOW_OFFSET: u32 = 0xb307;
    pub const TPL1_MODE_CNTL: u32 = 0xb309;
}

/// Pack `a6xx_reg_xy`: `X[13:0] | (Y[13:0] << 16)`.
#[inline]
pub const fn reg_xy(x: u32, y: u32) -> u32 {
    (x & 0x3fff) | ((y & 0x3fff) << 16)
}

/// Pack `a6xx_scissor_xy`: `X[15:0] | (Y[15:0] << 16)`.
#[inline]
pub const fn scissor_xy(x: u32, y: u32) -> u32 {
    (x & 0xffff) | ((y & 0xffff) << 16)
}

/// Pack `a8xx_bin_size`: `BINW[9:0] (shr 5) | BINH[26:16] (shr 4)`.
#[inline]
pub const fn a8xx_bin_size(bin_w: u32, bin_h: u32) -> u32 {
    ((bin_w >> 5) & 0x3ff) | (((bin_h >> 4) & 0x7ff) << 16)
}

/// Pack `a8xx_bin_cntl` (`GRAS_SC_BIN_CNTL` & `RB_CNTL`):
/// `BINW[9:0] (shr 5) | RENDER_MODE[13:11] | BINH[26:16] (shr 4)`.
/// `render_mode`: `0 = RENDERING_PASS`, `1 = BINNING_PASS`.
#[inline]
pub const fn a8xx_bin_cntl(bin_w: u32, bin_h: u32, render_mode: u32) -> u32 {
    a8xx_bin_size(bin_w, bin_h) | ((render_mode & 0x7) << 11)
}

/// Pack `RB_MRT_GMEM_DIMENSION[n]` (A8XX): `WIDTH[14:0] | (HEIGHT[14:0] << 16)`.
#[inline]
pub const fn rb_mrt_gmem_dim(w: u32, h: u32) -> u32 {
    (w & 0x7fff) | ((h & 0x7fff) << 16)
}

/// Pack `SP_VS_CNTL_0` (A8XX): `THREADMODE=MULTI(0) | HALF[6:1] | FULL[12:7] | BRANCHSTACK[19:14] | MERGEDREGS[20]`.
#[inline]
pub const fn sp_vs_cntl_0(full_regs: u32, half_regs: u32, branchstack: u32, mergedregs: bool) -> u32 {
    ((half_regs & 0x3f) << 1)
        | ((full_regs & 0x3f) << 7)
        | ((branchstack & 0x3f) << 14)
        | ((mergedregs as u32) << 20)
}

/// Pack `SP_PS_CNTL_0` (A8XX): `THREADMODE=MULTI(0) | HALF[6:1] | FULL[12:7] | BRANCHSTACK[19:14] | THREADSIZE[20] | VARYING[22] | LODPIXMASK[23] | INOUTREGOVERLAP[24] | PIXLODENABLE[26] | MERGEDREGS[31]`.
#[inline]
pub const fn sp_ps_cntl_0(
    full_regs: u32,
    half_regs: u32,
    branchstack: u32,
    threadsize: ThreadSize,
    varying: bool,
    mergedregs: bool,
) -> u32 {
    ((half_regs & 0x3f) << 1)
        | ((full_regs & 0x3f) << 7)
        | ((branchstack & 0x3f) << 14)
        | ((threadsize as u32) << 20)
        | ((varying as u32) << 22)
        | (1u32 << 23) // LODPIXMASK (enable all 4 helper invocations in 2x2 quad)
        | (1u32 << 24) // INOUTREGOVERLAP
        | (1u32 << 26) // PIXLODENABLE (enable helper invocations for sam / derivatives)
        | ((mergedregs as u32) << 31)
}

/// Pack `RB_MRT[n].BUF_INFO` (A7XX+/A8XX).
#[inline]
pub const fn rb_mrt_buf_info(format: u32, tile_mode: u32, ubwc: bool, swap: u32) -> u32 {
    (format & 0xff)
        | ((tile_mode & 0x3) << 8)
        | ((ubwc as u32) << 11)
        | ((swap & 0x3) << 13)
}

/// Pack `RB_RESOLVE_SYSTEM_BUFFER_INFO` (A7XX+/A8XX):
/// `TILE_MODE[1:0] | FLAGS[2] | SAMPLES[4:3] | SWAP[6:5] | COLOR_FORMAT[14:7]`.
/// - Linear RGBA8: `0x1800`
/// - UBWC 5.0 RGBA8 (`TILE6_3`, `FLAGS=1`): `0x1807`
#[inline]
pub const fn rb_resolve_system_buf_info(
    format: u32,
    tile_mode: u32,
    ubwc: bool,
    swap: u32,
) -> u32 {
    (tile_mode & 0x3)
        | ((ubwc as u32) << 2)
        | ((swap & 0x3) << 5)
        | ((format & 0xff) << 7)
}

/// Pack `a6xx_flag_buffer_pitch` (`RB_COLOR_FLAG_BUFFER_0_PITCH` / `RB_RESOLVE_SYSTEM_FLAG_BUFFER_PITCH`):
/// `PITCH[10:0] = ubwc_pitch >> 6`, `ARRAY_PITCH[28:11] = ubwc_layer_size >> 7` (`a6xx.xml:3946`).
#[inline]
pub const fn rb_flag_buffer_pitch(ubwc_pitch: u32, ubwc_layer_size: u64) -> u32 {
    ((ubwc_pitch >> 6) & 0x7ff) | ((((ubwc_layer_size >> 7) as u32) & 0x3ffff) << 11)
}

/// Pack `RB_MRT[n].CONTROL` (`ROP_CODE=ROP_COPY(0xc<<3=0x60) | COMPONENT_ENABLE[10:7]`, blend disabled).
#[inline]
pub const fn rb_mrt_control(comp_mask: u32) -> u32 {
    rb_mrt_control_full(false, false, comp_mask)
}

/// Pack `RB_MRT[n].CONTROL` with blend enable + blend_alpha enable.
#[inline]
pub const fn rb_mrt_control_full(blend: bool, blend_alpha: bool, comp_mask: u32) -> u32 {
    (blend as u32)
        | ((blend_alpha as u32) << 1)
        | (0xcu32 << 3)
        | ((comp_mask & 0xf) << 7)
}

/// Pack `RB_MRT[n].BLEND_CONTROL`.
#[inline]
pub const fn rb_mrt_blend_control(
    rgb_src: u32,
    rgb_op: u32,
    rgb_dst: u32,
    alpha_src: u32,
    alpha_op: u32,
    alpha_dst: u32,
) -> u32 {
    (rgb_src & 0x1f)
        | ((rgb_op & 0x7) << 5)
        | ((rgb_dst & 0x1f) << 8)
        | ((alpha_src & 0x1f) << 16)
        | ((alpha_op & 0x7) << 21)
        | ((alpha_dst & 0x1f) << 24)
}

/// Pack `SP_MRT_BLEND_CNTL[n]` (A8XX): `COMPONENT_WRITE_MASK` in `[10:7]` (`0x780` for RGBA, blend disabled).
#[inline]
pub const fn sp_mrt_blend_cntl(comp_mask: u32) -> u32 {
    sp_mrt_blend_cntl_full(false, false, comp_mask)
}

/// Pack `SP_MRT_BLEND_CNTL[n]` (A8XX mandatory mirror of `RB_MRT[n].CONTROL`).
#[inline]
pub const fn sp_mrt_blend_cntl_full(blend: bool, blend_alpha: bool, comp_mask: u32) -> u32 {
    (blend as u32) | ((blend_alpha as u32) << 1) | ((comp_mask & 0xf) << 7)
}

/// Pack `RB_BLEND_CNTL` & `SP_BLEND_CNTL` (mirrored on A8XX).
#[inline]
pub const fn rb_blend_cntl(
    enable_blend_mask: u32,
    independent_blend: bool,
    alpha_to_cov: bool,
    alpha_to_one: bool,
    sample_mask: u16,
) -> u32 {
    (enable_blend_mask & 0xff)
        | ((independent_blend as u32) << 8)
        | ((alpha_to_cov as u32) << 10)
        | ((alpha_to_one as u32) << 11)
        | ((sample_mask as u32) << 16)
}

/// Pack `RB_DEPTH_CNTL` (A8XX, 1:1 with Qualcomm `vulkan.adreno.so` `0x306d10..0x306d8c`):
/// `Z_TEST[0] | Z_WRITE[1] | ZFUNC[4:2] | Z_READ_ENABLE[5] | Z_CLAMP_ENABLE[6] | Z_BOUNDS[7]`.
#[inline]
pub const fn rb_depth_cntl(
    z_test: bool,
    z_write: bool,
    z_func: u32,
    z_clamp: bool,
    z_bounds: bool,
) -> u32 {
    let z_read = z_test || z_write;
    (z_test as u32)
        | ((z_write as u32) << 1)
        | ((z_func & 0x7) << 2)
        | ((z_read as u32) << 5)
        | ((z_clamp as u32) << 6)
        | ((z_bounds as u32) << 7)
}

/// Pack `RB_STENCIL_CNTL` (`0x8880`, 1:1 with Qualcomm `vulkan.adreno.so` `0x306da0..0x306e50`):
/// `STENCIL[0] | STENCIL_BF[1] | STENCIL_READ[2] | FUNC[10:8] | FAIL[13:11] | ZPASS[16:14] | ZFAIL[19:17]`
/// `| FUNC_BF[22:20] | FAIL_BF[25:23] | ZPASS_BF[28:26] | ZFAIL_BF[31:29]`.
#[inline]
pub const fn rb_stencil_cntl(
    enable: bool,
    front_func: u32,
    front_fail: u32,
    front_zpass: u32,
    front_zfail: u32,
    back_func: u32,
    back_fail: u32,
    back_zpass: u32,
    back_zfail: u32,
) -> u32 {
    if !enable {
        return 0;
    }
    let two_sided = (front_func != back_func)
        || (front_fail != back_fail)
        || (front_zpass != back_zpass)
        || (front_zfail != back_zfail);
    0x5 // STENCIL_ENABLE (bit 0) | STENCIL_READ_ENABLE (bit 2), matches Qualcomm 0x306da0 mov w16, #0x5
        | ((two_sided as u32) << 1)
        | ((front_func & 0x7) << 8)
        | ((front_fail & 0x7) << 11)
        | ((front_zpass & 0x7) << 14)
        | ((front_zfail & 0x7) << 17)
        | ((back_func & 0x7) << 20)
        | ((back_fail & 0x7) << 23)
        | ((back_zpass & 0x7) << 26)
        | ((back_zfail & 0x7) << 29)
}

/// Pack `GRAS_SU_CNTL` (`CULL_FRONT[0] | CULL_BACK[1] | FRONT_CW[2] | POLY_OFFSET[11]`).
#[inline]
pub const fn gras_su_cntl(cull_front: bool, cull_back: bool, ccw_is_front: bool, poly_offset: bool) -> u32 {
    (cull_front as u32)
        | ((cull_back as u32) << 1)
        | ((!ccw_is_front as u32) << 2)
        | ((poly_offset as u32) << 11)
}

/// Pack `VFD_FETCH_INSTR[i]` dword 0.
#[inline]
pub const fn vfd_fetch_instr_0(
    offset: u32,
    instanced: bool,
    hw_fmt: u32,
    swap: u32,
    is_float: bool,
) -> u32 {
    (offset & 0xfff)
        | ((instanced as u32) << 12)
        | ((hw_fmt & 0xff) << 14)
        | ((swap & 0x3) << 22)
        | ((is_float as u32) << 25)
        | (1u32 << 29)
}

/// Pack `VFD_DEST_CNTL[i]`: `WRITEMASK[3:0] | (REGID[7:0] << 4)`.
#[inline]
pub const fn vfd_dest_cntl(writemask: u32, regid_val: u32) -> u32 {
    (writemask & 0xf) | ((regid_val & 0xff) << 4)
}

/// A8XX Texture Memory Object descriptor (16 dwords / 64 bytes, `a8xx_descriptors.xml`).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct A8xxTexMemobj {
    pub dw: [u32; 16],
}

impl A8xxTexMemobj {
    /// Build a Gen8 (`A8XX_TEX_MEMOBJ`, `a8xx_descriptors.xml`) 2D texture descriptor (64B).
    ///
    /// Verified bit-for-bit against Mesa `a8xx_descriptors.xml` & `fd6_view.cc`:
    /// - `dw[0]`: `BASE_LO[31:6]` (64B-aligned GPU VA)
    /// - `dw[1]`: `BASE_HI[16:0]` | `TYPE[19:17]` (`A6XX_TEX_2D=1`) | `DEPTH[31:20]` (`1`)
    /// - `dw[2]`: `WIDTH[14:0]` | `HEIGHT[29:15]` | `SAMPLES[31:30]` (`0=MSAA_ONE`)
    /// - `dw[3]`: `FMT[7:0]` | `SWAP[9:8]` | `SWIZ_X/Y/Z/W[21:10]` (`X=3,Y=4,Z=5,W=6`)
    /// - `dw[4]`: `TILE_MODE[1:0]` | `SRGB[5]`
    /// - `dw[6]`: `TEX_LINE_OFFSET[23:0]` (`pitch_bytes * 8` in bits!) | `MIPLVLS[31:28]`
    pub fn build_2d(
        hw_fmt: u32,
        tile_mode: u32,
        swap: u32,
        srgb: bool,
        width: u32,
        height: u32,
        pitch_bytes: u32,
        base_iova: u64,
        mip_levels: u32,
    ) -> Self {
        Self::build_2d_swiz(hw_fmt, tile_mode, swap, srgb, width, height, pitch_bytes, base_iova, mip_levels, [3, 4, 5, 6])
    }

    pub fn build_2d_swiz(
        hw_fmt: u32,
        tile_mode: u32,
        swap: u32,
        srgb: bool,
        width: u32,
        height: u32,
        pitch_bytes: u32,
        base_iova: u64,
        mip_levels: u32,
        swiz: [u32; 4],
    ) -> Self {
        let mut dw = [0u32; 16];
        dw[0] = (base_iova as u32) & !0x3f;
        dw[1] = (((base_iova >> 32) as u32) & 0x1_ffff)
            | (1u32 << 17) // A6XX_TEX_2D = 1
            | (1u32 << 20); // DEPTH = 1 layer
        dw[2] = (width & 0x7fff) | ((height & 0x7fff) << 15);
        dw[3] = (hw_fmt & 0xff)
            | ((swap & 0x3) << 8)
            | ((swiz[0] & 0x7) << 10)
            | ((swiz[1] & 0x7) << 13)
            | ((swiz[2] & 0x7) << 16)
            | ((swiz[3] & 0x7) << 19);
        dw[4] = (tile_mode & 0x3) | ((srgb as u32) << 5);
        let pitch_bits = pitch_bytes.saturating_mul(8);
        dw[6] = (pitch_bits & 0x00ff_ffff)
            | ((mip_levels.saturating_sub(1) & 0xf) << 28);
        Self { dw }
    }
}

/// A8XX Texture Sampler descriptor (4 dwords / 16 bytes, `a8xx_descriptors.xml`).
/// `MIPMAPING_DIS` is at `dw0[1]`.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct A8xxTexSamp {
    pub dw: [u32; 4],
}

impl A8xxTexSamp {
    /// Build a Gen8 (`A8XX_TEX_SAMP`, `a8xx_descriptors.xml`) sampler descriptor (16B).
    /// Note: `wrap_*` use `a6xx_tex_clamp` encoding (`0=REPEAT, 1=CLAMP_TO_EDGE, 2=MIRROR_REPEAT, 3=CLAMP_TO_BORDER`).
    pub fn build(
        mag_linear: bool,
        min_linear: bool,
        mip_linear: bool,
        mip_disable: bool,
        wrap_s: u32,
        wrap_t: u32,
        wrap_r: u32,
        aniso_max: u32,
    ) -> Self {
        let mut dw = [0u32; 4];
        dw[0] = ((mip_linear as u32) << 0)
            | ((mip_disable as u32) << 1)
            | ((mag_linear as u32) << 2)
            | ((min_linear as u32) << 4)
            | ((wrap_s & 0x7) << 6)
            | ((wrap_t & 0x7) << 9)
            | ((wrap_r & 0x7) << 12)
            | ((aniso_max & 0x7) << 29);
        Self { dw }
    }
}

/// Pack `VFD_CNTL_0`: `FETCH_CNT[5:0] | (DECODE_CNT[5:0] << 8)`.
#[inline]
pub const fn vfd_cntl_0(fetch_cnt: u32, decode_cnt: u32) -> u32 {
    (fetch_cnt & 0x3f) | ((decode_cnt & 0x3f) << 8)
}

/// Pack `VFD_CNTL_1`: `REGID4VTX | REGID4INST | REGID4PRIMID | REGID4VIEWID`.
#[inline]
pub const fn vfd_cntl_1(vtx_regid: u32, inst_regid: u32) -> u32 {
    (vtx_regid & 0xff)
        | ((inst_regid & 0xff) << 8)
        | (REGID_UNUSED << 16)
        | (REGID_UNUSED << 24)
}

/// Pack `PC_VS_INPUT_CNTL` (`0x9b0c`, A8XX mandatory!): `INSTR_CNT[5:0] | SIDEBAND_CNT[8:6]`.
#[inline]
pub const fn pc_vs_input_cntl(instr_cnt: u32, sideband_cnt: u32) -> u32 {
    (instr_cnt & 0x3f) | ((sideband_cnt & 0x7) << 6)
}

/// Pack `vgt_draw_initiator_a4xx` for `CP_DRAW_INDX_OFFSET` (`0x38`).
#[inline]
pub const fn draw_initiator(prim_type: u32, src_sel: u32, use_vis: bool) -> u32 {
    (prim_type & 0x3f) | ((src_sel & 0x3) << 6) | ((use_vis as u32) << 8)
}

/// Verified A8XX `RB_CCU_CACHE_CNTL` (`0x88e5`) & VPC/PC GMEM carveouts
/// for Adreno 825 (2 slices, 4 CCUs, 2.375 MiB GMEM = `0x260000`, `fd6_calc_gmem_cache_offsets` `a8xx_gen2`):
/// - GMEM: color=`0x1e8000` (EIGHTH=3), depth=`0x0e8000` (FULL=0) -> `0x00e8_c1e8`, usable GMEM=`0x0e8000` (928 KiB)
/// - SYSMEM: color=`0x100000` (FULL=0), depth=`0x040000` (THREE_QUARTER=3) -> `0xc040_0100`
pub const RB_CCU_CACHE_CNTL_A825_GMEM: u32 = 0x00e8_c1e8;
pub const RB_CCU_CACHE_CNTL_A825_SYSMEM: u32 = 0x0080_0180; // verified stock Adreno 825 (0x44030000)
pub const A825_GMEM_USABLE_BYTES: u32 = 0x000e_8000; // 928 KiB conservative usable GMEM
pub const A825_TILE_ALIGN_W: u32 = 64;
pub const A825_TILE_ALIGN_H: u32 = 32;

pub struct A825VpcGmemCfg {
    pub attr_size: u32,
    pub attr_base: u32,
    pub pos_size: u32,
    pub pos_base: u32,
    pub bv_pos_size: u32,
    pub bv_pos_base: u32,
}

pub const A825_VPC_SYSMEM: A825VpcGmemCfg = A825VpcGmemCfg {
    attr_size: 0xc000,
    attr_base: 0x218000,
    pos_size: 0x6000,
    pos_base: 0x200000,
    bv_pos_size: 0x6000,
    bv_pos_base: 0x248000,
};

pub const A825_VPC_GMEM: A825VpcGmemCfg = A825VpcGmemCfg {
    attr_size: 0xc000,
    attr_base: 0x210000,
    pos_size: 0x6000,
    pos_base: 0x1f8000,
    bv_pos_size: 0x8000,
    bv_pos_base: 0x240000,
};

/// Compute optimal GMEM bin dimensions `(bin_w, bin_h, nbins_x, nbins_y)` for Adreno 825
/// (2 slices, 4 CCUs, 928 KiB usable GMEM budget, `64x32` tile alignment).
pub fn compute_a825_gmem_bins(width: u32, height: u32, cpp: u32) -> (u32, u32, u32, u32) {
    let align_up = |v: u32, a: u32| (v + a - 1) & !(a - 1);
    let w_aligned = align_up(width.max(1), A825_TILE_ALIGN_W);
    let h_aligned = align_up(height.max(1), A825_TILE_ALIGN_H);
    let max_pixels = A825_GMEM_USABLE_BYTES / cpp.max(1);

    // Fits in a single bin?
    if (w_aligned as u64) * (h_aligned as u64) <= (max_pixels as u64) {
        return (w_aligned, h_aligned, 1, 1);
    }

    // Subdivide to keep bins nearly square and aligned to 64x32
    let mut nbins_x = 1u32;
    let mut nbins_y = 1u32;
    loop {
        let bw = align_up((w_aligned + nbins_x - 1) / nbins_x, A825_TILE_ALIGN_W);
        let bh = align_up((h_aligned + nbins_y - 1) / nbins_y, A825_TILE_ALIGN_H);
        if (bw as u64) * (bh as u64) <= (max_pixels as u64) {
            let nx = (width + bw - 1) / bw;
            let ny = (height + bh - 1) / bh;
            return (bw, bh, nx.max(1), ny.max(1));
        }
        if bw >= bh {
            nbins_x += 1;
        } else {
            nbins_y += 1;
        }
    }
}

/// UBWC 5.0 (`ubwc_mode=5`, `hbb=16`, `mal=32`) 2D single-mip surface layout for 32bpp (`cpp=4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ubwc5Layout {
    pub width: u32,
    pub height: u32,
    pub cpp: u32,
    pub pixel_pitch: u32,
    pub pixel_offset: u64,
    pub pixel_size: u64,
    pub meta_pitch: u32,
    pub meta_height: u32,
    pub meta_size: u64,
    pub total_size: u64,
}

/// Compute exact Mesa `fd6_layout.c` UBWC 5.0 (`TILE6_3`) single-mip layout for 32bpp formats
/// (`R8G8B8A8_UNORM`, `D24_UNORM_S8_UINT`, `D32_SFLOAT`).
pub fn compute_ubwc5_layout_32bpp(width: u32, height: u32) -> Ubwc5Layout {
    let align_up = |v: u32, a: u32| (v + a - 1) & !(a - 1);
    let align_up64 = |v: u64, a: u64| (v + a - 1) & !(a - 1);
    let cpp = 4u32;
    // pitchalign = cpp_shift(2) + 6 = 8 -> 256 bytes; heightalign = 16 pixels
    let pixel_pitch = align_up(width.max(1) * cpp, 256);
    let nblocksy = align_up(height.max(1), 16);
    let pixel_size = align_up64((pixel_pitch as u64) * (nblocksy as u64), 4096);
    // UBWC block = 16x4 pixels for cpp=4; meta align = 64x16, plane align = 4096
    let meta_pitch = align_up((width.max(1) + 15) / 16, 64);
    let meta_height = align_up((height.max(1) + 3) / 4, 16);
    let meta_size = align_up64((meta_pitch as u64) * (meta_height as u64), 4096);
    // Meta buffer precedes pixel data in memory (fd6_layout.c:383-392)
    Ubwc5Layout {
        width,
        height,
        cpp,
        pixel_pitch,
        pixel_offset: meta_size,
        pixel_size,
        meta_pitch,
        meta_height,
        meta_size,
        total_size: meta_size + pixel_size,
    }
}

/// Helper: pack `SP_REG_PROG_ID_0..3` for a simple FS using only `ij_persp_pixel`.
#[inline]
pub const fn sp_reg_prog_id_0_unused() -> u32 {
    REGID_UNUSED | (REGID_UNUSED << 8) | (REGID_UNUSED << 16) | (REGID_UNUSED << 24)
}

#[inline]
pub const fn sp_reg_prog_id_0_face(face_regid: u32) -> u32 {
    (face_regid & 0xff)
        | (REGID_UNUSED << 8)
        | (REGID_UNUSED << 16)
        | (REGID_UNUSED << 24)
}

#[inline]
pub const fn sp_reg_prog_id_1_persp(ij_persp_regid: u32) -> u32 {
    (ij_persp_regid & 0xff)
        | (REGID_UNUSED << 8)
        | (REGID_UNUSED << 16)
        | (REGID_UNUSED << 24)
}

#[inline]
pub const fn sp_reg_prog_id_2_unused() -> u32 {
    REGID_UNUSED | (REGID_UNUSED << 8) | (REGID_UNUSED << 16) | (REGID_UNUSED << 24)
}

#[inline]
pub const fn sp_reg_prog_id_2_fragcoord(xy_regid: u32, zw_regid: u32) -> u32 {
    REGID_UNUSED
        | (REGID_UNUSED << 8)
        | ((xy_regid & 0xff) << 16)
        | ((zw_regid & 0xff) << 24)
}

#[inline]
pub const fn sp_reg_prog_id_3_unused() -> u32 {
    REGID_UNUSED | (REGID_UNUSED << 8)
}

/// Pack `SP_PS_OUTPUT_CNTL`: no depth/sampmask/stencilref outputs.
#[inline]
pub const fn sp_ps_output_cntl_color_only() -> u32 {
    (REGID_UNUSED << 8) | (REGID_UNUSED << 16) | (REGID_UNUSED << 24)
}

/// Pack `SP_VS_OUTPUT_REG[0]` for 2 outputs (slot A = `reg_a`, slot B = `reg_b`, both vec4 `0xf`).
#[inline]
pub const fn sp_vs_output_reg_pair(reg_a: u32, mask_a: u32, reg_b: u32, mask_b: u32) -> u32 {
    (reg_a & 0xff)
        | ((mask_a & 0xf) << 8)
        | ((reg_b & 0xff) << 16)
        | ((mask_b & 0xf) << 24)
}

/// Pack `SP_VS_VPC_DEST_REG[0]` for up to 4 output locations.
#[inline]
pub const fn sp_vs_vpc_dest_reg(loc0: u32, loc1: u32, loc2: u32, loc3: u32) -> u32 {
    (loc0 & 0xff) | ((loc1 & 0xff) << 8) | ((loc2 & 0xff) << 16) | ((loc3 & 0xff) << 24)
}

/// Pack `VPC_VS_CNTL`: `STRIDE_IN_VPC[7:0] | POSITIONLOC[15:8] | PSIZELOC[23:16]`.
#[inline]
pub const fn vpc_vs_cntl(stride_in_vpc: u32, pos_loc: u32) -> u32 {
    (stride_in_vpc & 0xff) | ((pos_loc & 0xff) << 8) | (0xff << 16)
}

/// Pack `VPC_PS_CNTL`: `NUMNONPOSVAR[7:0] | PRIMIDLOC(0xff)[15:8] | VARYING[16] | VIEWIDLOC(0xff)[31:24]`.
#[inline]
pub const fn vpc_ps_cntl(num_nonpos_var: u32, varying: bool) -> u32 {
    (num_nonpos_var & 0xff) | (0xff << 8) | ((varying as u32) << 16) | (0xff << 24)
}

/// Convenience `regid` re-export for graphics callers.
#[inline]
pub const fn gfx_regid(gpr: u32, comp: u32) -> u32 {
    regid(gpr, comp)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_a8xx_gfx_bitfields_and_gmem_bins() {
        // 256x256 fits in 1 bin
        assert_eq!(compute_a825_gmem_bins(256, 256, 4), (256, 256, 1, 1));
        assert_eq!(a8xx_bin_size(256, 256), 0x0010_0008);
        assert_eq!(rb_mrt_gmem_dim(256, 256), 0x0100_0100);

        // 1080x2400 fits within 928 KiB usable GMEM
        let (bw, bh, nx, ny) = compute_a825_gmem_bins(1080, 2400, 4);
        assert_eq!(bw % 64, 0);
        assert_eq!(bh % 32, 0);
        assert!((bw as u64) * (bh as u64) * 4 <= A825_GMEM_USABLE_BYTES as u64);
        assert!(nx * bw >= 1080 && ny * bh >= 2400);

        // UBWC 5.0 256x256 RGBA8
        let u = compute_ubwc5_layout_32bpp(256, 256);
        assert_eq!(u.pixel_pitch, 1024);
        assert_eq!(u.meta_size, 4096);
        assert_eq!(u.pixel_offset, 4096);
        assert_eq!(u.pixel_size, 256 * 1024);
        assert_eq!(u.total_size, 4096 + 256 * 1024);

        // Draw initiator: DI_PT_TRILIST (4) | AUTO_INDEX (2<<6=0x80)
        assert_eq!(
            draw_initiator(fmt::DI_PT_TRILIST, fmt::DI_SRC_SEL_AUTO_INDEX, false),
            0x84
        );
        assert_eq!(
            draw_initiator(fmt::DI_PT_TRILIST, fmt::DI_SRC_SEL_AUTO_INDEX, true),
            0x184
        );
        assert_eq!(pc_vs_input_cntl(0, 1), 0x40);
        assert_eq!(marker::RM6_BIN_RESOLVE | marker::USES_GMEM, 0x86);
    }

    #[test]
    fn test_1280x2772_gmem_and_ubwc5_encodings() {
        // POCO F7 native portrait 1280x2772 RGBA8 GMEM tiling
        let (bw, bh, nx, ny) = compute_a825_gmem_bins(1280, 2772, 4);
        assert_eq!((bw, bh, nx, ny), (448, 480, 3, 6));
        assert!((bw as u64) * (bh as u64) * 4 <= A825_GMEM_USABLE_BYTES as u64);

        // POCO F7 native portrait 1280x2772 UBWC 5.0 layout
        let u = compute_ubwc5_layout_32bpp(1280, 2772);
        assert_eq!(u.pixel_pitch, 5120);
        assert_eq!(u.meta_pitch, 128);
        assert_eq!(u.meta_height, 704);
        assert_eq!(u.meta_size, 90_112);
        assert_eq!(u.pixel_size, 14_254_080);
        assert_eq!(u.total_size, 14_344_192);

        // Linear vs UBWC 5.0 RGBA8 register encodings
        assert_eq!(
            rb_mrt_buf_info(fmt::FMT6_8_8_8_8_UNORM, fmt::TILE6_LINEAR, false, fmt::SWAP_WZYX),
            0x0030
        );
        assert_eq!(
            rb_mrt_buf_info(fmt::FMT6_8_8_8_8_UNORM, fmt::TILE6_3, true, fmt::SWAP_WZYX),
            0x0B30
        );
        assert_eq!(
            rb_resolve_system_buf_info(
                fmt::FMT6_8_8_8_8_UNORM,
                fmt::TILE6_LINEAR,
                false,
                fmt::SWAP_WZYX
            ),
            0x1800
        );
        assert_eq!(
            rb_resolve_system_buf_info(
                fmt::FMT6_8_8_8_8_UNORM,
                fmt::TILE6_3,
                true,
                fmt::SWAP_WZYX
            ),
            0x1807
        );
        // Flag buffer pitch: meta_pitch=128 (>>6 = 2), meta_size=90112 (>>7 = 704)
        assert_eq!(rb_flag_buffer_pitch(128, 90_112), 2 | (704 << 11));
    }
}
