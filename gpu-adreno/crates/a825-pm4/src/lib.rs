//! Zero-dependency Adreno Gen8 PM4 Type-4 / Type-7 command stream builder
//! and Freedreno `.rd` capture dumper.

pub mod gfx;
pub use gfx::{
    GfxA2dBlit, GfxBlendState, GfxDepthStencilState, GfxDepthTarget, GfxDrawCall, GfxDrawItem,
    GfxDrawKind, GfxIndexedDrawCall, GfxIndirectDraw, GfxPipelineState, GfxRasterState,
    GfxRenderPassExtras, GfxRenderTarget, GfxScissor, GfxVertexAttr, GfxVertexBinding,
    GfxViewport, UbwcLayout,
};

use a825_hw::{
    load_state6, pm4_op, reg, sp_cs_cntl_0, sp_cs_cntl_1, sp_cs_config, sp_cs_const_config,
    sp_cs_ndrange_0, sp_cs_ndrange_7, sp_cs_wge_cntl, sp_cs_wie_cntl_0, sp_cs_wie_cntl_1,
    ThreadSize, REGID_UNUSED, SP_UPDATE_CNTL_A8XX_ALL_CS,
};
use std::fs::File;
use std::io::{self, Write};
use std::path::Path;

/// Compute odd parity bit required by Adreno PM4 Type-4 / Type-7 headers.
#[inline]
pub const fn odd_parity_bit(val: u32) -> u32 {
    if (val.count_ones() & 1) == 0 {
        1
    } else {
        0
    }
}

/// Encode a PM4 Type-4 header writing `count` consecutive registers starting at `reg_off`.
#[inline]
pub const fn pkt4_hdr(reg_off: u32, count: u32) -> u32 {
    let r = reg_off & 0x7_ffff;
    let c = count & 0x7f;
    (4u32 << 28) | (odd_parity_bit(r) << 27) | (r << 8) | (odd_parity_bit(c) << 7) | c
}

/// Encode a PM4 Type-7 header for `opcode` with `count` payload dwords.
#[inline]
pub const fn pkt7_hdr(opcode: u32, count: u32) -> u32 {
    let op = opcode & 0x7f;
    let c = count & 0x7fff;
    (7u32 << 28) | (odd_parity_bit(op) << 23) | (op << 16) | (odd_parity_bit(c) << 15) | c
}

/// Compute dispatch parameters for Adreno Gen8 (`CP_EXEC_CS`).
#[derive(Debug, Clone, Copy)]
pub struct ComputeDispatch {
    pub shader_iova: u64,
    /// Number of 32-byte (4-instruction) blocks (`SP_CS_INSTR_SIZE`).
    pub instr_blocks: u32,
    pub full_regs: u32,
    pub half_regs: u32,
    pub constlen_vec4: u32,
    pub local_size: [u32; 3],
    pub num_groups: [u32; 3],
    /// Optional workgroup/local ID register mappings (`None` => `REGID_UNUSED`).
    pub wgid_const: Option<u32>,
    pub wgsize_const: Option<u32>,
    pub local_id_reg: Option<u32>,
    pub linear_local_id_reg: Option<u32>,
}

/// Pure-Rust PM4 command stream accumulator.
#[derive(Debug, Default, Clone)]
pub struct CmdStream {
    dwords: Vec<u32>,
}

impl CmdStream {
    pub fn new() -> Self {
        Self {
            dwords: Vec::with_capacity(256),
        }
    }

    pub fn as_dwords(&self) -> &[u32] {
        &self.dwords
    }

    pub fn size_bytes(&self) -> u64 {
        (self.dwords.len() * 4) as u64
    }

    #[inline]
    pub fn emit(&mut self, dw: u32) {
        self.dwords.push(dw);
    }

    #[inline]
    pub fn emit_qw(&mut self, qw: u64) {
        self.dwords.push(qw as u32);
        self.dwords.push((qw >> 32) as u32);
    }

    #[inline]
    pub fn emit_pkt4(&mut self, reg_off: u32, count: u32) {
        self.emit(pkt4_hdr(reg_off, count));
    }

    #[inline]
    pub fn emit_pkt7(&mut self, opcode: u32, count: u32) {
        self.emit(pkt7_hdr(opcode, count));
    }

    #[inline]
    pub fn emit_reg(&mut self, reg_off: u32, val: u32) {
        self.emit_pkt4(reg_off, 1);
        self.emit(val);
    }

    #[inline]
    pub fn emit_reg64(&mut self, reg_off: u32, val: u64) {
        self.emit_pkt4(reg_off, 2);
        self.emit_qw(val);
    }

    pub fn emit_nop(&mut self) {
        self.emit_pkt7(pm4_op::CP_NOP, 0);
    }

    pub fn emit_wait_for_idle(&mut self) {
        self.emit_pkt7(pm4_op::CP_WAIT_FOR_IDLE, 0);
    }

    pub fn emit_wait_mem_writes(&mut self) {
        self.emit_pkt7(pm4_op::CP_WAIT_MEM_WRITES, 0);
    }

    /// `CP_MEM_WRITE`: write one 32-bit value to `gpuaddr`.
    pub fn emit_mem_write32(&mut self, gpuaddr: u64, val: u32) {
        self.emit_pkt7(pm4_op::CP_MEM_WRITE, 3);
        self.emit_qw(gpuaddr);
        self.emit(val);
    }

    /// `CP_LOAD_STATE6_FRAG`: directly load `vec4` constants (`4 * num_units` dwords)
    /// into compute shader constant RAM starting at `dst_vec4_off`.
    pub fn emit_cs_consts_direct(&mut self, dst_vec4_off: u32, dwords: &[u32]) {
        assert!(!dwords.is_empty() && dwords.len() % 4 == 0);
        let num_units = (dwords.len() / 4) as u32;
        self.emit_pkt7(pm4_op::CP_LOAD_STATE6_FRAG, 3 + dwords.len() as u32);
        self.emit(load_state6::hdr0(
            dst_vec4_off,
            load_state6::ST6_CONSTANTS,
            load_state6::SS6_DIRECT,
            load_state6::SB6_CS_SHADER,
            num_units,
        ));
        self.emit(0);
        self.emit(0);
        for &w in dwords {
            self.emit(w);
        }
    }

    /// Emit full Adreno Gen8 (`A8XX`) compute state + `CP_EXEC_CS` + idle/memory barriers.
    pub fn emit_compute_dispatch(&mut self, d: &ComputeDispatch, const_dwords: Option<&[u32]>) {
        // 1. Reset pending CP_LOAD_STATE6 queues (A8XX SP_UPDATE_CNTL)
        self.emit_reg(reg::SP_UPDATE_CNTL, SP_UPDATE_CNTL_A8XX_ALL_CS);

        // 2. Program constant length & SP CS configuration
        self.emit_reg(
            reg::SP_CS_CONST_CONFIG,
            sp_cs_const_config(d.constlen_vec4.max(4), true),
        );
        self.emit_reg(reg::SP_CS_CONFIG, sp_cs_config(true));
        self.emit_reg(
            reg::SP_CS_CNTL_0,
            sp_cs_cntl_0(d.full_regs, d.half_regs, 8, ThreadSize::Thread128, true),
        );
        self.emit_reg(reg::SP_CS_CNTL_1, sp_cs_cntl_1(1, 0));

        // 3. Workgroup counts & shader size/resources
        self.emit_pkt4(reg::SP_CS_KERNEL_GROUP_X, 3);
        self.emit(d.num_groups[0]);
        self.emit(d.num_groups[1]);
        self.emit(d.num_groups[2]);

        self.emit_reg(reg::SP_CS_INSTR_SIZE, d.instr_blocks.max(1));
        self.emit_reg(reg::SP_CS_TSIZE, 0);
        self.emit_reg(reg::SP_CS_USIZE, 0);

        // 4. Workgroup & workitem enumeration control (matches Mesa A7XX/A8XX)
        let wgid_c = d.wgid_const.unwrap_or(REGID_UNUSED);
        let wgsize_c = d.wgsize_const.unwrap_or(REGID_UNUSED);
        let local_id_r = d.local_id_reg.unwrap_or(REGID_UNUSED);
        let lin_local_r = d.linear_local_id_reg.unwrap_or(REGID_UNUSED);
        self.emit_reg(
            reg::SP_CS_WGE_CNTL,
            sp_cs_wge_cntl(lin_local_r, ThreadSize::Thread128, false, 0, 0),
        );
        self.emit_reg(
            reg::SP_CS_WIE_CNTL_0,
            sp_cs_wie_cntl_0(wgid_c, wgsize_c, REGID_UNUSED, local_id_r),
        );
        self.emit_reg(
            reg::SP_CS_WIE_CNTL_1,
            sp_cs_wie_cntl_1(lin_local_r, ThreadSize::Thread128, false),
        );
        self.emit_reg(reg::SP_CS_HYSTERESIS, 0);

        // 5. NDRange 0..=7
        self.emit_pkt4(reg::SP_CS_NDRANGE_0, 7);
        self.emit(sp_cs_ndrange_0(
            3,
            d.local_size[0],
            d.local_size[1],
            d.local_size[2],
        ));
        self.emit(d.local_size[0] * d.num_groups[0]); // GLOBALSIZE_X
        self.emit(0); // GLOBALOFF_X
        self.emit(d.local_size[1] * d.num_groups[1]); // GLOBALSIZE_Y
        self.emit(0); // GLOBALOFF_Y
        self.emit(d.local_size[2] * d.num_groups[2]); // GLOBALSIZE_Z
        self.emit(0); // GLOBALOFF_Z
        self.emit_reg(
            reg::SP_CS_NDRANGE_7,
            sp_cs_ndrange_7(d.local_size[0], d.local_size[1], d.local_size[2]),
        );

        // 6. Program counter offset + 64-bit shader IOVA
        self.emit_pkt4(reg::SP_CS_PROGRAM_COUNTER_OFFSET, 3);
        self.emit(0);
        self.emit_qw(d.shader_iova);

        // 7. Optional direct compute constants upload
        if let Some(c) = const_dwords {
            self.emit_cs_consts_direct(0, c);
        }

        // 8. Dispatch compute workgroups!
        self.emit_pkt7(pm4_op::CP_EXEC_CS, 4);
        self.emit(0);
        self.emit(d.num_groups[0]);
        self.emit(d.num_groups[1]);
        self.emit(d.num_groups[2]);

        // 9. Drain SP and flush memory writes before timestamp retires
        self.emit_wait_for_idle();
        self.emit_wait_mem_writes();
    }
}

/// Write a Freedreno `.rd` file (`yv-re pm4 disasm` compatible) for debugging/auditing.
pub fn write_rd_file(
    path: &Path,
    chip_id: u32,
    cmd_name: &str,
    buffers: &[(u64, &[u8])],
    ibs: &[(u64, u32)],
) -> io::Result<()> {
    let mut f = File::create(path)?;
    fn write_sec(f: &mut File, kind: u32, data: &[u8]) -> io::Result<()> {
        f.write_all(&kind.to_le_bytes())?;
        f.write_all(&(data.len() as u32).to_le_bytes())?;
        f.write_all(data)
    }
    fn addr64(addr: u64, len: u32) -> [u8; 12] {
        let mut b = [0u8; 12];
        b[0..4].copy_from_slice(&(addr as u32).to_le_bytes());
        b[4..8].copy_from_slice(&len.to_le_bytes());
        b[8..12].copy_from_slice(&((addr >> 32) as u32).to_le_bytes());
        b
    }

    write_sec(&mut f, 14, &(chip_id as u64).to_le_bytes())?; // RD_CHIP_ID
    let mut cname = cmd_name.as_bytes().to_vec();
    cname.push(0);
    write_sec(&mut f, 2, &cname)?; // RD_CMD

    for &(gpuaddr, bytes) in buffers {
        write_sec(&mut f, 3, &addr64(gpuaddr, bytes.len() as u32))?; // RD_GPUADDR
        write_sec(&mut f, 12, bytes)?; // RD_BUFFER_CONTENTS
    }
    for &(gpuaddr, sizedwords) in ibs {
        write_sec(&mut f, 6, &addr64(gpuaddr, sizedwords))?; // RD_CMDSTREAM_ADDR
    }
    f.flush()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pm4_odd_parity_and_exec_cs() {
        // CP_NOP (0x10, 1 bit -> parity 0), count 0 (0 bits -> parity 1)
        let nop = pkt7_hdr(pm4_op::CP_NOP, 0);
        assert_eq!(nop >> 28, 7);
        assert_eq!((nop >> 16) & 0x7f, 0x10);
        assert_eq!((nop >> 23) & 1, 0);
        assert_eq!((nop >> 15) & 1, 1);

        let mut cs = CmdStream::new();
        cs.emit_mem_write32(0x1000_2000, 0xDEAD_BEEF);
        cs.emit_wait_for_idle();
        assert_eq!(cs.as_dwords().len(), 5);
    }
}
