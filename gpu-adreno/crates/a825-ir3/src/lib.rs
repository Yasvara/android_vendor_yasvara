//! Zero-dependency Adreno Gen8 `ir3` 64-bit shader ISA encoder for bring-up,
//! meta-shaders, and the SPIR-V compute & graphics compiler.
//!
//! Bit encodings verified against Mesa 26.3 `src/freedreno/isa/ir3-{common,cat0,cat1,cat2,cat3,cat6}.xml`
//! and `tests/disasm.c`.

#![allow(dead_code)]

pub mod alu;
pub mod cat01;
pub mod disasm;
pub mod mem_tex;
pub mod opt;

/// Sync flag bit `(sy)` — wait for outstanding `cat6` global load/store ops.
pub const BIT_SY: u64 = 1 << 60;
/// Short-sync flag bit `(ss)` — wait for high-latency SFU/ALU ops.
pub const BIT_SS: u64 = 1 << 44;

/// Attach `(sy)` sync bit to an encoded `ir3` instruction.
#[inline]
pub const fn with_sy(instr: u64) -> u64 {
    instr | BIT_SY
}

/// Attach `(ss)` short-sync bit to an encoded `ir3` instruction.
#[inline]
pub const fn with_ss(instr: u64) -> u64 {
    instr | BIT_SS
}

/// `nop` (`cat0`, opc=0).
#[inline]
pub const fn nop() -> u64 {
    0
}

/// `end` (`cat0`, verified verbatim from Mesa `tu_device.cc`: `0x0300_0000_0000_0000`).
#[inline]
pub const fn end() -> u64 {
    0x0300_0000_0000_0000
}

/// `mov.u32u32 r<dst>, <imm32>` (`cat1`, `SRC_TYPE = u32 (3)`, `DST_TYPE = u32 (3)`,
/// `SRC_MODE = immed (0b10)`).
#[inline]
pub const fn mov_u32_imm(dst_reg: u8, imm32: u32) -> u64 {
    let cat: u64 = 1 << 61;
    let src_mode_imm: u64 = 0b10 << 53;
    let src_type_u32: u64 = 3 << 50;
    let dst_type_u32: u64 = 3 << 46;
    let dst: u64 = (dst_reg as u64) << 32;
    cat | src_mode_imm | src_type_u32 | dst_type_u32 | dst | (imm32 as u64)
}

/// `mov.u32u32 r<dst>, c<const_reg>` (`cat1`, `SRC_MODE = const (0b01)`).
#[inline]
pub const fn mov_u32_const(dst_reg: u8, const_reg: u16) -> u64 {
    let cat: u64 = 1 << 61;
    let src_mode_const: u64 = 0b01 << 53;
    let src_type_u32: u64 = 3 << 50;
    let dst_type_u32: u64 = 3 << 46;
    let dst: u64 = (dst_reg as u64) << 32;
    let src: u64 = (const_reg as u64) & 0x7ff;
    cat | src_mode_const | src_type_u32 | dst_type_u32 | dst | src
}

/// `mov.u32u32 r<dst>, r<src>` (`cat1`, `SRC_MODE = gpr (0b00)`).
#[inline]
pub const fn mov_u32_gpr(dst_reg: u8, src_reg: u8) -> u64 {
    let cat: u64 = 1 << 61;
    let src_type_u32: u64 = 3 << 50;
    let dst_type_u32: u64 = 3 << 46;
    let dst: u64 = (dst_reg as u64) << 32;
    cat | src_type_u32 | dst_type_u32 | dst | (src_reg as u64)
}

/// `mov.f32f32 r<dst>, <imm_f32>` (`cat1`, `SRC_TYPE = f32 (1)`, `DST_TYPE = f32 (1)`,
/// `SRC_MODE = immed (0b10)`).
#[inline]
pub fn mov_f32_imm(dst_reg: u8, val: f32) -> u64 {
    let cat: u64 = 1 << 61;
    let src_mode_imm: u64 = 0b10 << 53;
    let src_type_f32: u64 = 1 << 50;
    let dst_type_f32: u64 = 1 << 46;
    let dst: u64 = (dst_reg as u64) << 32;
    cat | src_mode_imm | src_type_f32 | dst_type_f32 | dst | (val.to_bits() as u64)
}

/// `mov.f32f32 r<dst>, r<src>` (`cat1`, `SRC_MODE = gpr (0b00)`).
#[inline]
pub const fn mov_f32_gpr(dst_reg: u8, src_reg: u8) -> u64 {
    let cat: u64 = 1 << 61;
    let src_type_f32: u64 = 1 << 50;
    let dst_type_f32: u64 = 1 << 46;
    let dst: u64 = (dst_reg as u64) << 32;
    cat | src_type_f32 | dst_type_f32 | dst | (src_reg as u64)
}

/// `mov.f32f32 r<dst>, c<const_reg>` (`cat1`, `SRC_MODE = const (0b01)`).
#[inline]
pub const fn mov_f32_const(dst_reg: u8, const_reg: u16) -> u64 {
    let cat: u64 = 1 << 61;
    let src_mode_const: u64 = 0b01 << 53;
    let src_type_f32: u64 = 1 << 50;
    let dst_type_f32: u64 = 1 << 46;
    let dst: u64 = (dst_reg as u64) << 32;
    cat | src_mode_const | src_type_f32 | dst_type_f32 | dst | ((const_reg as u64) & 0x7ff)
}

/// `cat2` 2-source ALU opcodes (`bits 58:53`, verified from `ir3-cat2.xml`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u64)]
pub enum Cat2Op {
    AddF = 0b000000,
    MinF = 0b000001,
    MaxF = 0b000010,
    MulF = 0b000011,
    AddU = 0b010000,
    AddS = 0b010001,
    SubU = 0b010010,
    SubS = 0b010011,
    MinU = 0b010110,
    MinS = 0b010111,
    MaxU = 0b011000,
    MaxS = 0b011001,
    AndB = 0b011100,
    OrB = 0b011101,
    XorB = 0b011111,
    MulU24 = 0b110000,
    MulS24 = 0b110001,
    MullU = 0b110010,
    ShlB = 0b110110,
    ShrB = 0b110111,
    AshrB = 0b111000,
}

/// `cat2` 16-bit `#multisrc` operand (`ir3-common.xml`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MultiSrc {
    /// Full GPR `regid(gpr, comp)`.
    Gpr(u8),
    /// Constant register `(vec4_idx << 2) | comp`.
    Const(u16),
    /// 11-bit signed/unsigned immediate (`-1024..=1023` or `0..=1023`).
    Imm11(i16),
}

impl MultiSrc {
    #[inline]
    pub const fn encode(self) -> u16 {
        match self {
            MultiSrc::Gpr(r) => r as u16,
            MultiSrc::Const(c) => (0b010 << 11) | (c & 0x7ff),
            MultiSrc::Imm11(v) => (0b100 << 11) | ((v as u16) & 0x7ff),
        }
    }
}

/// Encode a full-precision 32-bit `cat2` 2-source ALU instruction (`r<dst> = op(src1, src2)`).
#[inline]
pub const fn cat2(op: Cat2Op, dst_reg: u8, src1: MultiSrc, src2: MultiSrc) -> u64 {
    let cat: u64 = 2 << 61;
    let opc: u64 = (op as u64) << 53;
    let full: u64 = 1 << 52;
    let dst: u64 = (dst_reg as u64) << 32;
    let s2: u64 = (src2.encode() as u64) << 16;
    let s1: u64 = src1.encode() as u64;
    cat | opc | full | dst | s2 | s1
}

/// `cat2` `cmps.u.<cond>` condition codes (`bits 50:48`, `ir3-cat2.xml`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u64)]
pub enum CmpCond {
    Lt = 0,
    Le = 1,
    Gt = 2,
    Ge = 3,
    Eq = 4,
    Ne = 5,
}

/// `cmps.u.<cond> r<dst>, src1, src2` (`cat2`, `opc = 0b010100`, returns `1` or `0`).
#[inline]
pub const fn cmps_u(cond: CmpCond, dst_reg: u8, src1: MultiSrc, src2: MultiSrc) -> u64 {
    let cat: u64 = 2 << 61;
    let opc: u64 = 0b010100u64 << 53;
    let full: u64 = 1 << 52;
    let c: u64 = (cond as u64) << 48;
    let dst: u64 = (dst_reg as u64) << 32;
    let s2: u64 = (src2.encode() as u64) << 16;
    let s1: u64 = src1.encode() as u64;
    cat | opc | full | c | dst | s2 | s1
}

/// `bary.f` (or `flat.b` when `flat = true`) fragment varying interpolation (`cat2`, `opc = 0b111001`).
///
/// Verified bit-for-bit against Mesa `tests/disasm.c`:
/// `(rpt2)bary.f (ei)r0.z, (r)0, r0.x` == `0x4730_8a02_0000_2000`.
/// - `loc`: VPC scalar varying slot (`0..=127`), encoded as `Imm11(loc)` in `SRC1`.
/// - `ij_reg`: `regid` of `ij_persp_pixel` (typically `r0.x = 0`).
/// - `repeat`: `0` for 1 scalar, `3` for `vec4` (`SRC1_R` at bit 43 auto-set when `repeat > 0`).
/// - `ei`: **MUST be `true` on the final `bary.f` in a fragment shader** to release varying LM!
#[inline]
pub const fn bary_f(dst_reg: u8, loc: u16, ij_reg: u8, repeat: u8, ei: bool, flat: bool) -> u64 {
    let cat: u64 = 2 << 61;
    let opc: u64 = 0b111001u64 << 53;
    let full: u64 = 1 << 52;
    let flat_bit: u64 = (flat as u64) << 50;
    let ei_bit: u64 = (ei as u64) << 47;
    let src1_r: u64 = if repeat > 0 { 1 << 43 } else { 0 };
    let rpt: u64 = ((repeat & 0x3) as u64) << 40;
    let dst: u64 = (dst_reg as u64) << 32;
    let s2: u64 = (ij_reg as u64) << 16;
    let s1: u64 = (0b100u64 << 11) | ((loc as u64) & 0x7ff);
    cat | opc | full | flat_bit | ei_bit | src1_r | rpt | dst | s2 | s1
}

/// `cat3` 13-bit `#cat3-src` operand (`ir3-cat3.xml`): GPR (`00_0_00_reg`) or Const (`10_const11`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cat3Src {
    Gpr(u8),
    Const(u16),
}

impl Cat3Src {
    #[inline]
    pub const fn encode(self) -> u16 {
        match self {
            Cat3Src::Gpr(r) => r as u16,
            Cat3Src::Const(c) => (0b10 << 11) | (c & 0x7ff),
        }
    }
}

/// `sel.b32 r<dst>, src1, r<src2_gpr>, src3` (`cat3`, `opc = 0b1001`):
/// `r<dst> = (r<src2_gpr> != 0) ? src1 : src3`.
#[inline]
pub const fn sel_b32(dst_reg: u8, src1: Cat3Src, src2_gpr: u8, src3: Cat3Src) -> u64 {
    let cat: u64 = 3 << 61;
    let opc: u64 = 0b1001u64 << 55;
    let s2: u64 = (src2_gpr as u64) << 47;
    let dst: u64 = (dst_reg as u64) << 32;
    let s3: u64 = (src3.encode() as u64) << 16;
    let s1: u64 = src1.encode() as u64;
    cat | opc | s2 | dst | s3 | s1
}

/// `mad.f32 r<dst>, src1, r<src2_gpr>, src3` (`cat3`, `opc = 0b0111`):
/// `r<dst> = src1 * r<src2_gpr> + src3`.
#[inline]
pub const fn mad_f32(dst_reg: u8, src1: Cat3Src, src2_gpr: u8, src3: Cat3Src) -> u64 {
    let cat: u64 = 3 << 61;
    let opc: u64 = 0b0111u64 << 55;
    let s2: u64 = (src2_gpr as u64) << 47;
    let dst: u64 = (dst_reg as u64) << 32;
    let s3: u64 = (src3.encode() as u64) << 16;
    let s1: u64 = src1.encode() as u64;
    cat | opc | s2 | dst | s3 | s1
}

/// `ldg.u32 r<dst>, g[r<addr_reg> + <imm_off>], <dwords>` (`cat6`, opc=0).
///
/// `addr_reg` holds the 64-bit GPU VA across `(addr_reg, addr_reg + 1)`.
#[inline]
pub const fn ldg_u32(dst_reg: u8, addr_reg: u8, imm_off: i16, dwords: u8) -> u64 {
    let cat: u64 = 6 << 61;
    let ty_u32: u64 = 3 << 49;
    let dst: u64 = (dst_reg as u64) << 32;
    let size: u64 = ((dwords as u64) & 0x7) << 24;
    let bit23: u64 = 1 << 23;
    let src1: u64 = (addr_reg as u64) << 14;
    let off: u64 = (((imm_off as u16) & 0x1fff) as u64) << 1;
    let bit0: u64 = 1;
    cat | ty_u32 | dst | size | bit23 | src1 | off | bit0
}

/// `stg.u32 g[r<addr_reg> + <imm_off>], r<val_reg>, <dwords>` (`cat6`, opc=3).
#[inline]
pub const fn stg_u32(addr_reg: u8, val_reg: u8, imm_off: i16, dwords: u8) -> u64 {
    let cat: u64 = 6 << 61;
    let opc_stg: u64 = 0b00011 << 54;
    let ty_u32: u64 = 3 << 49;
    let src1: u64 = (addr_reg as u64) << 41;
    let dst_off: u64 = 1 << 40;
    let off_u = (imm_off as u16) & 0x1fff;
    let off_lo: u64 = ((off_u & 0xff) as u64) << 32;
    let size: u64 = ((dwords as u64) & 0x7) << 24;
    let bit23: u64 = 1 << 23;
    let off_hi: u64 = (((off_u >> 8) & 0x1f) as u64) << 9;
    let src3: u64 = (val_reg as u64) << 1;
    cat | opc_stg | ty_u32 | src1 | dst_off | off_lo | size | bit23 | off_hi | src3
}

/// Assemble a self-contained Adreno Gen8 compute shader that stores `magic`
/// to `dst_gpuaddr` using immediate operands, padded to a 4-instruction (32-byte) block.
pub fn assemble_store_magic_imm(dst_gpuaddr: u64, magic: u32) -> Vec<u64> {
    let lo = dst_gpuaddr as u32;
    let hi = (dst_gpuaddr >> 32) as u32;
    let mut prog = vec![
        mov_u32_imm(0, lo),
        mov_u32_imm(1, hi),
        mov_u32_imm(2, magic),
        nop(),
        nop(),
        nop(),
        stg_u32(0, 2, 0, 1),
        end(),
    ];
    while prog.len() % 4 != 0 {
        prog.push(nop());
    }
    prog
}

/// Assemble a compute shader that reads `dst_lo = c0.x`, `dst_hi = c0.y`, `val = c0.z`
/// from compute constant RAM (`CP_LOAD_STATE6_FRAG`) and stores `val` to `g[dst]`.
pub fn assemble_store_from_const() -> Vec<u64> {
    let mut prog = vec![
        mov_u32_const(0, 0),
        mov_u32_const(1, 1),
        mov_u32_const(2, 2),
        nop(),
        nop(),
        nop(),
        stg_u32(0, 2, 0, 1),
        end(),
    ];
    while prog.len() % 4 != 0 {
        prog.push(nop());
    }
    prog
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ir3_encodings() {
        assert_eq!(end(), 0x0300_0000_0000_0000);
        let add = cat2(Cat2Op::AddU, 4, MultiSrc::Gpr(0), MultiSrc::Imm11(7));
        assert_eq!(add >> 61, 2);
        assert_eq!((add >> 53) & 0x3f, Cat2Op::AddU as u64);
        assert_eq!((add >> 52) & 1, 1);
        assert_eq!((add >> 32) & 0xff, 4);

        let ld = ldg_u32(8, 0, 0, 1);
        assert_eq!(ld >> 61, 6);
        assert_eq!((ld >> 54) & 0x1f, 0);
        assert_eq!(ld & 1, 1);

        let prog = assemble_store_magic_imm(0x10_0000_4000, 0xA825_C0DE);
        assert_eq!(prog.len(), 8);

        // Exact bit-for-bit verification against Mesa tests/disasm.c:
        // `(rpt2)bary.f (ei)r0.z, (r)0, r0.x` == 0x47308a02_00002000
        assert_eq!(bary_f(2, 0, 0, 2, true, false), 0x4730_8a02_0000_2000);

        // Verify sel.b32 & cmps.u
        let s = sel_b32(4, Cat3Src::Gpr(1), 0, Cat3Src::Gpr(2));
        assert_eq!(s >> 61, 3);
        assert_eq!((s >> 55) & 0xf, 0b1001);

        let cmp = cmps_u(CmpCond::Eq, 3, MultiSrc::Gpr(0), MultiSrc::Imm11(1));
        assert_eq!(cmp >> 61, 2);
        assert_eq!((cmp >> 53) & 0x3f, 0b010100);
        assert_eq!((cmp >> 48) & 7, CmpCond::Eq as u64);
    }

    #[test]
    fn test_animated_triangle_vs_and_fs() {
        let vs = assemble_animated_triangle_vs();
        assert_eq!(vs.len(), 64);
        assert_eq!(vs.len() % 16, 0);
        assert!(vs.contains(&end()));
        assert_eq!(vs[0], mov_f32_const(12, 0));
        assert_eq!(vs[1], mov_f32_const(13, 1));
        assert_eq!(vs[2], mov_f32_const(14, 2));

        let fs = assemble_triangle_fs();
        assert_eq!(fs.len(), 16);
        assert_eq!(fs.len() % 16, 0);
        assert_eq!(fs[3], bary_f(7, 3, 0, 0, true, false));
        assert_eq!((fs[3] >> 47) & 1, 1);
        assert_eq!(fs[7], end());
    }
}

/// Assemble a Step 5 animated RGB triangle Vertex Shader (`ir3`, Gen8/A825).
/// Reads `c0.x = cos(theta)`, `c0.y = sin(theta)`, `c0.z = scale`, `c0.w = 0.0`
/// uploaded via `CP_LOAD_STATE6_GEOM` (`SB6_VS_SHADER = 0x8`, `dst_off = 0`).
pub fn assemble_animated_triangle_vs() -> Vec<u64> {
    let mut prog = vec![
        mov_f32_const(12, 0),
        mov_f32_const(13, 1),
        mov_f32_const(14, 2),
        mov_f32_imm(15, -1.0),
        mov_f32_imm(20, 0.0),
        mov_f32_imm(21, 1.0),
        mov_f32_imm(22, 0.75),
        mov_f32_imm(23, -0.75),
        cmps_u(CmpCond::Eq, 16, MultiSrc::Gpr(0), MultiSrc::Imm11(0)),
        cmps_u(CmpCond::Eq, 17, MultiSrc::Gpr(0), MultiSrc::Imm11(1)),
        nop(),
        nop(),
        nop(),
        sel_b32(18, Cat3Src::Gpr(22), 17, Cat3Src::Gpr(20)),
        sel_b32(19, Cat3Src::Gpr(23), 17, Cat3Src::Gpr(22)),
        sel_b32(8, Cat3Src::Gpr(21), 16, Cat3Src::Gpr(20)),
        sel_b32(9, Cat3Src::Gpr(21), 17, Cat3Src::Gpr(20)),
        sel_b32(10, Cat3Src::Gpr(20), 17, Cat3Src::Gpr(21)),
        mov_f32_gpr(11, 21),
        nop(),
        nop(),
        nop(),
        sel_b32(18, Cat3Src::Gpr(23), 16, Cat3Src::Gpr(18)),
        sel_b32(19, Cat3Src::Gpr(23), 16, Cat3Src::Gpr(19)),
        sel_b32(10, Cat3Src::Gpr(20), 16, Cat3Src::Gpr(10)),
        mov_f32_gpr(6, 20),
        mov_f32_gpr(7, 21),
        nop(),
        nop(),
        nop(),
        cat2(Cat2Op::MulF, 24, MultiSrc::Gpr(18), MultiSrc::Gpr(12)),
        cat2(Cat2Op::MulF, 25, MultiSrc::Gpr(19), MultiSrc::Gpr(13)),
        cat2(Cat2Op::MulF, 26, MultiSrc::Gpr(18), MultiSrc::Gpr(13)),
        cat2(Cat2Op::MulF, 27, MultiSrc::Gpr(19), MultiSrc::Gpr(12)),
        nop(),
        nop(),
        nop(),
        cat2(Cat2Op::MulF, 25, MultiSrc::Gpr(25), MultiSrc::Gpr(15)),
        nop(),
        nop(),
        nop(),
        cat2(Cat2Op::AddF, 24, MultiSrc::Gpr(24), MultiSrc::Gpr(25)),
        cat2(Cat2Op::AddF, 26, MultiSrc::Gpr(26), MultiSrc::Gpr(27)),
        nop(),
        nop(),
        nop(),
        cat2(Cat2Op::MulF, 4, MultiSrc::Gpr(24), MultiSrc::Gpr(14)),
        cat2(Cat2Op::MulF, 5, MultiSrc::Gpr(26), MultiSrc::Gpr(14)),
        nop(),
        nop(),
        nop(),
        end(),
    ];
    while prog.len() % 16 != 0 {
        prog.push(nop());
    }
    prog
}

/// Assemble a minimal Step 5 RGB triangle Fragment Shader (`ir3`, Gen8/A825).
pub fn assemble_triangle_fs() -> Vec<u64> {
    let mut prog = vec![
        bary_f(4, 0, 0, 0, false, false),
        bary_f(5, 1, 0, 0, false, false),
        bary_f(6, 2, 0, 0, false, false),
        bary_f(7, 3, 0, 0, true, false),
        nop(),
        nop(),
        nop(),
        end(),
    ];
    while prog.len() % 16 != 0 {
        prog.push(nop());
    }
    prog
}

/// Assemble a fullscreen-triangle textured Blit Vertex Shader (`ir3`, Gen8/A825).
/// Inputs: `r0.x` = `gl_VertexIndex` (0, 1, 2); `c0` = `[u0, v0, du, dv]`.
/// Outputs: `r1.xyzw` (regid 4) = `gl_Position`, `r2.xyzw` (regid 8) = `uv` varying.
pub fn assemble_blit_vs() -> Vec<u64> {
    let mut prog = vec![
        mov_f32_const(12, 0), // r3.x = u0
        mov_f32_const(13, 1), // r3.y = v0
        mov_f32_const(14, 2), // r3.z = du
        mov_f32_const(15, 3), // r3.w = dv
        mov_f32_imm(20, -1.0),
        mov_f32_imm(21, 3.0),
        mov_f32_imm(22, 0.0),
        mov_f32_imm(23, 1.0),
        mov_f32_imm(24, 2.0),
        cmps_u(CmpCond::Eq, 16, MultiSrc::Gpr(0), MultiSrc::Imm11(1)), // r4.x = (vid == 1)
        cmps_u(CmpCond::Eq, 17, MultiSrc::Gpr(0), MultiSrc::Imm11(2)), // r4.y = (vid == 2)
        nop(),
        nop(),
        nop(),
        sel_b32(4, Cat3Src::Gpr(21), 16, Cat3Src::Gpr(20)),  // r1.x = vid==1 ? 3.0 : -1.0
        sel_b32(5, Cat3Src::Gpr(21), 17, Cat3Src::Gpr(20)),  // r1.y = vid==2 ? 3.0 : -1.0
        mov_f32_gpr(6, 22),                                  // r1.z = 0.0
        mov_f32_gpr(7, 23),                                  // r1.w = 1.0
        sel_b32(25, Cat3Src::Gpr(24), 16, Cat3Src::Gpr(22)), // r6.y = vid==1 ? 2.0 : 0.0
        sel_b32(26, Cat3Src::Gpr(24), 17, Cat3Src::Gpr(22)), // r6.z = vid==2 ? 2.0 : 0.0
        nop(),
        nop(),
        nop(),
        cat2(Cat2Op::MulF, 25, MultiSrc::Gpr(25), MultiSrc::Gpr(14)), // raw_u * du
        cat2(Cat2Op::MulF, 26, MultiSrc::Gpr(26), MultiSrc::Gpr(15)), // raw_v * dv
        nop(),
        nop(),
        nop(),
        cat2(Cat2Op::AddF, 8, MultiSrc::Gpr(12), MultiSrc::Gpr(25)),  // r2.x = u0 + raw_u * du
        cat2(Cat2Op::AddF, 9, MultiSrc::Gpr(13), MultiSrc::Gpr(26)),  // r2.y = v0 + raw_v * dv
        mov_f32_gpr(10, 22),                                          // r2.z = 0.0
        mov_f32_gpr(11, 23),                                          // r2.w = 1.0
        nop(),
        nop(),
        nop(),
        end(),
    ];
    while prog.len() % 16 != 0 {
        prog.push(nop());
    }
    prog
}

/// Assemble a fullscreen-triangle textured Blit Fragment Shader (`ir3`, Gen8/A825).
/// Inputs: `r0.xy` = `ij_persp_pixel`, varying loc 0..1 = `(u, v)`.
/// Samples bindless base 0, tex slot 0, samp slot 8 -> outputs `r2.xyzw` (regid 8).
pub fn assemble_blit_fs() -> Vec<u64> {
    let desc = mem_tex::Cat5Desc {
        base: 0,
        tex_idx: 0,
        samp_idx: 8,
        wrmask: 0xf,
        dim: mem_tex::TexDim::D2,
        ty: mem_tex::TexType::F32,
        shadow: false,
        offset: false,
        proj: false,
        s2en: false,
        full_src1: true,
    };
    let mut prog = vec![
        bary_f(4, 0, 0, 0, false, false), // r1.x = u
        bary_f(5, 1, 0, 0, true, false),  // r1.y = v (ei)
        with_ss(nop()),
        cat01::nop_rpt(5),                // 6-cycle ALU->cat5 delay
        mem_tex::sam_bindless(8, 4, desc),// r2.xyzw = sample(r1.xy)
        with_sy(nop()),
        nop(),
        nop(),
        end(),
    ];
    while prog.len() % 16 != 0 {
        prog.push(nop());
    }
    prog
}

#[cfg(test)]
mod blit_tests {
    use super::*;
    #[test]
    fn test_blit_shaders_valid() {
        let vs = assemble_blit_vs();
        let fs = assemble_blit_fs();
        let vs_res = disasm::validate_program(&vs);
        let fs_res = disasm::validate_program(&fs);
        assert!(vs_res.is_ok(), "blit vs invalid: {:?}\n{}", vs_res, disasm::disassemble_program(&vs));
        assert!(fs_res.is_ok(), "blit fs invalid: {:?}\n{}", fs_res, disasm::disassemble_program(&fs));
    }
}
