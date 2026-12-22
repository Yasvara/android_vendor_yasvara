//! Adreno 825 (SM8735 / `gen8_6_0`) hardware constants, Gen8 register offsets,
//! PM4 opcodes, and bitfield builders.
//!
//! Verified against SM8735 kernel `adreno-gpulist.h`, live `/dev/kgsl-3d0` probe on
//! POCO F7 (`cf49eff5`), and Mesa 26.3 `a6xx.xml` / `adreno_pm4.xml` (`A8XX`).

#![allow(dead_code)]

pub mod gfx;
pub use gfx::{fmt, gfx_pm4_op, gfx_reg, gpu_event, marker};

/// Hardware identity & verified SM8735 / Adreno 825 (`gen8_6_0`) limits.
pub mod a825 {
    pub const CHIP_ID: u32 = 0x4403_0000;
    pub const PHYSICAL_SLICES: u32 = 2;
    pub const GMEM_SIZE_BYTES: u32 = 0x0026_0000; // 2.375 MiB (2,490,368 B)
    pub const UCHE_GMEM_ALIGNMENT: u64 = 64 * 1024 * 1024;
    pub const UCHE_TRAP_BASE: u64 = 0x0001_FFFF_FFFF_F000;
    pub const UBWC_MODE_5_0: u32 = 5;
    pub const HIGHEST_BANK_BIT: u32 = 16;
    pub const MIN_ACCESS_LENGTH: u32 = 32;
    pub const GPU_VA64_SIZE: u64 = 0x0040_0000_0000; // 256 GiB
    pub const HWSCHED_MAX_DISPATCH_NUMIBS: usize = 82;
    pub const HWSCHED_MAX_IBS: usize = 2000;
    pub const PAGE_SIZE: usize = 4096;
}

/// Adreno PM4 Type-7 packet opcodes (`adreno_pm4.xml`).
pub mod pm4_op {
    pub const CP_NOP: u32 = 0x10;
    pub const CP_WAIT_MEM_WRITES: u32 = 0x12;
    pub const CP_WAIT_FOR_ME: u32 = 0x13;
    pub const CP_WAIT_FOR_IDLE: u32 = 0x26;
    pub const CP_LOAD_STATE6_GEOM: u32 = 0x32;
    pub const CP_EXEC_CS: u32 = 0x33;
    pub const CP_LOAD_STATE6_FRAG: u32 = 0x34;
    pub const CP_LOAD_STATE6: u32 = 0x36;
    pub const CP_MEM_WRITE: u32 = 0x3d;
    pub const CP_INDIRECT_BUFFER: u32 = 0x3f;
    pub const CP_EXEC_CS_INDIRECT: u32 = 0x41;
    pub const CP_EVENT_WRITE7: u32 = 0x46;
    pub const CP_SET_MARKER: u32 = 0x65;
}

/// Adreno Gen8 (`A7XX-` / `A8XX`) register offsets (`a6xx.xml` + `a825_local.xml`).
pub mod reg {
    // CP / UCHE
    pub const CP_APERTURE_CNTL_HOST: u32 = 0x081c;
    pub const UCHE_MODE_CNTL: u32 = 0x0e01;
    pub const UCHE_TRAP_BASE_LO: u32 = 0x0e08;
    pub const UCHE_TRAP_BASE_HI: u32 = 0x0e09;

    // SP Compute (A7XX / A8XX)
    pub const SP_CS_CNTL_0: u32 = 0xa9b0;
    pub const SP_CS_CNTL_1: u32 = 0xa9b1;
    pub const SP_CS_BOOLEAN_CF_MASK: u32 = 0xa9b2;
    pub const SP_CS_PROGRAM_COUNTER_OFFSET: u32 = 0xa9b3;
    pub const SP_CS_BASE_LO: u32 = 0xa9b4;
    pub const SP_CS_BASE_HI: u32 = 0xa9b5;
    pub const SP_CS_PVT_MEM_PARAM: u32 = 0xa9b6;
    pub const SP_CS_PVT_MEM_BASE_LO: u32 = 0xa9b7;
    pub const SP_CS_PVT_MEM_BASE_HI: u32 = 0xa9b8;
    pub const SP_CS_PVT_MEM_SIZE: u32 = 0xa9b9;
    pub const SP_CS_TSIZE: u32 = 0xa9ba;
    pub const SP_CS_CONFIG: u32 = 0xa9bb;
    pub const SP_CS_INSTR_SIZE: u32 = 0xa9bc;
    pub const SP_CS_PVT_MEM_STACK_OFFSET: u32 = 0xa9bd;
    pub const SP_CS_HYSTERESIS: u32 = 0xa9be;
    pub const SP_CS_BINDLESS_INVALIDATE: u32 = 0xa9c0;
    pub const SP_CS_WIE_CNTL_0: u32 = 0xa9c2;
    pub const SP_CS_WIE_CNTL_1: u32 = 0xa9c3;
    pub const SP_CS_VGS_CNTL: u32 = 0xa9c5;
    pub const SP_CS_CONST_CONFIG: u32 = 0xa9cd;
    pub const SP_CS_NDRANGE_0: u32 = 0xa9d4;
    pub const SP_CS_NDRANGE_1: u32 = 0xa9d5;
    pub const SP_CS_NDRANGE_2: u32 = 0xa9d6;
    pub const SP_CS_NDRANGE_3: u32 = 0xa9d7;
    pub const SP_CS_NDRANGE_4: u32 = 0xa9d8;
    pub const SP_CS_NDRANGE_5: u32 = 0xa9d9;
    pub const SP_CS_NDRANGE_6: u32 = 0xa9da;
    pub const SP_CS_WGE_CNTL: u32 = 0xa9db;
    pub const SP_CS_KERNEL_GROUP_X: u32 = 0xa9dc;
    pub const SP_CS_KERNEL_GROUP_Y: u32 = 0xa9dd;
    pub const SP_CS_KERNEL_GROUP_Z: u32 = 0xa9de;
    pub const SP_CS_NDRANGE_7: u32 = 0xa9df;
    pub const SP_CS_BINDLESS_BASE_0: u32 = 0xa9e8; // 8 slots, stride 2
    pub const SP_CS_USIZE: u32 = 0xaa00;
    pub const SP_UPDATE_CNTL: u32 = 0xab1f;
}

/// Encode `a3xx_regid`: `(gpr << 2) | comp` (unused sentinel = `regid(63, 0) = 0xfc`).
#[inline]
pub const fn regid(gpr: u32, comp: u32) -> u32 {
    ((gpr & 0x3f) << 2) | (comp & 0x3)
}

pub const REGID_UNUSED: u32 = regid(63, 0);

/// `a6xx_threadsize` enum (`0 = THREAD64`, `1 = THREAD128`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum ThreadSize {
    Thread64 = 0,
    Thread128 = 1,
}

/// `SP_CS_CNTL_0` (A8XX): `THREADMODE`, `HALFREGFOOTPRINT`, `FULLREGFOOTPRINT`,
/// `BRANCHSTACK`, `THREADSIZE`, `FULLREGFOOTPRINT_LSB` (bit 27),
/// `HALFREGFOOTPRINT_LSB` (bit 30), `MERGEDREGS` (bit 31).
#[inline]
pub const fn sp_cs_cntl_0_a8xx(
    full_regs: u32,
    half_regs: u32,
    branchstack: u32,
    threadsize: ThreadSize,
    mergedregs: bool,
    full_lsb: bool,
    half_lsb: bool,
) -> u32 {
    1u32 | ((half_regs & 0x3f) << 1)
        | ((full_regs & 0x3f) << 7)
        | ((branchstack & 0x7f) << 13)
        | ((threadsize as u32) << 20)
        | ((full_lsb as u32) << 27)
        | ((half_lsb as u32) << 30)
        | ((mergedregs as u32) << 31)
}

/// `SP_CS_CNTL_0` (A8XX) convenience wrapper for whole vec4 register footprints.
#[inline]
pub const fn sp_cs_cntl_0(
    full_regs: u32,
    half_regs: u32,
    branchstack: u32,
    threadsize: ThreadSize,
    mergedregs: bool,
) -> u32 {
    sp_cs_cntl_0_a8xx(full_regs, half_regs, branchstack, threadsize, mergedregs, false, false)
}

/// `SP_CS_CNTL_1`: `SHARED_SIZE` [4:0], `CONSTANTRAMMODE` [6:5].
#[inline]
pub const fn sp_cs_cntl_1(shared_size: u32, const_ram_mode: u32) -> u32 {
    (shared_size & 0x1f) | ((const_ram_mode & 0x3) << 5)
}

/// `SP_CS_CONFIG`: `ENABLED` at bit 8.
#[inline]
pub const fn sp_cs_config(enabled: bool) -> u32 {
    (enabled as u32) << 8
}

/// `SP_CS_CONST_CONFIG` (`a6xx_xs_const_config`): `CONSTLEN` (shr 2) [7:0], `ENABLED` bit 8.
#[inline]
pub const fn sp_cs_const_config(constlen_vec4: u32, enabled: bool) -> u32 {
    ((constlen_vec4 >> 2) & 0xff) | ((enabled as u32) << 8)
}

/// `SP_CS_WIE_CNTL_0`: workgroup ID / size / offset / local ID register assignments.
#[inline]
pub const fn sp_cs_wie_cntl_0(
    wgid_const: u32,
    wgsize_const: u32,
    wgoffset_const: u32,
    localid_reg: u32,
) -> u32 {
    (wgid_const & 0xff)
        | ((wgsize_const & 0xff) << 8)
        | ((wgoffset_const & 0xff) << 16)
        | ((localid_reg & 0xff) << 24)
}

/// `SP_CS_WIE_CNTL_1` (`A7XX-`): `LINEARLOCALIDREGID` [7:0], `THREADSIZE` [8],
/// `WORKITEMRASTORDER` [15] (`0 = LINEAR`, `1 = TILED`).
#[inline]
pub const fn sp_cs_wie_cntl_1(
    linear_local_id_reg: u32,
    threadsize: ThreadSize,
    tiled: bool,
) -> u32 {
    (linear_local_id_reg & 0xff) | ((threadsize as u32) << 8) | ((tiled as u32) << 15)
}

/// `SP_CS_WGE_CNTL` (`A7XX-`): `LINEARLOCALIDREGID` [7:0], `THREADSIZE` [9],
/// `WORKGROUPRASTORDERZFIRSTEN` [11], `WGTILEWIDTH` [25:20], `WGTILEHEIGHT` [31:26].
#[inline]
pub const fn sp_cs_wge_cntl(
    linear_local_id_reg: u32,
    threadsize: ThreadSize,
    z_first: bool,
    wg_tile_w: u32,
    wg_tile_h: u32,
) -> u32 {
    (linear_local_id_reg & 0xff)
        | ((threadsize as u32) << 9)
        | ((z_first as u32) << 11)
        | ((wg_tile_w & 0x3f) << 20)
        | ((wg_tile_h & 0x3f) << 26)
}

/// `SP_CS_NDRANGE_0` (`A7XX-`): `KERNELDIM` [1:0], `LOCALSIZEX-1` [11:2],
/// `LOCALSIZEY-1` [21:12], `LOCALSIZEZ-1` [31:22].
#[inline]
pub const fn sp_cs_ndrange_0(dim: u32, lx: u32, ly: u32, lz: u32) -> u32 {
    (dim & 0x3)
        | ((lx.saturating_sub(1) & 0x3ff) << 2)
        | ((ly.saturating_sub(1) & 0x3ff) << 12)
        | ((lz.saturating_sub(1) & 0x3ff) << 22)
}

/// `SP_CS_NDRANGE_7` (`A7XX-`): last workgroup local size minus one.
#[inline]
pub const fn sp_cs_ndrange_7(lx: u32, ly: u32, lz: u32) -> u32 {
    ((lx.saturating_sub(1) & 0x3ff) << 2)
        | ((ly.saturating_sub(1) & 0x3ff) << 12)
        | ((lz.saturating_sub(1) & 0x3ff) << 22)
}

/// `SP_UPDATE_CNTL` (`A8XX`): bits 0..=5 clear pending `CP_LOAD_STATE6` queues.
pub const SP_UPDATE_CNTL_A8XX_ALL_CS: u32 = 0x3f;

/// `CP_LOAD_STATE6_0` header dword.
pub mod load_state6 {
    pub const ST6_SHADER: u32 = 0;
    pub const ST6_CONSTANTS: u32 = 1;
    pub const ST6_UBO: u32 = 2;
    pub const ST6_UAV: u32 = 3;

    pub const SS6_DIRECT: u32 = 0;
    pub const SS6_INDIRECT: u32 = 2;

    pub const SB6_VS_SHADER: u32 = 0x8;
    pub const SB6_FS_SHADER: u32 = 0xc;
    pub const SB6_CS_SHADER: u32 = 0xd;

    #[inline]
    pub const fn hdr0(
        dst_off: u32,
        state_type: u32,
        state_src: u32,
        state_block: u32,
        num_unit: u32,
    ) -> u32 {
        (dst_off & 0x3fff)
            | ((state_type & 0x3) << 14)
            | ((state_src & 0x3) << 16)
            | ((state_block & 0xf) << 18)
            | ((num_unit & 0x3ff) << 22)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_a825_register_bitfields() {
        assert_eq!(regid(63, 0), 0xfc);
        assert_eq!(sp_cs_config(true), 0x100);
        assert_eq!(sp_cs_const_config(4, true), 0x101);
        assert_eq!(sp_cs_ndrange_0(3, 1, 1, 1), 3);
        assert_eq!(
            load_state6::hdr0(
                0,
                load_state6::ST6_CONSTANTS,
                load_state6::SS6_DIRECT,
                load_state6::SB6_CS_SHADER,
                1
            ),
            (1 << 14) | (0xd << 18) | (1 << 22)
        );
    }
}
