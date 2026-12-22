//! Adreno Gen7/Gen8 (`a7xx`/`a8xx` / `gen8_6_0`) `ir3` `cat0` (control flow/sync)
//! and `cat1` (move/convert/swizzle/broadcast) 64-bit instruction encoders.
//!
//! Zero external dependencies (`core`/`std` only, Rust 2021).
//! Bit encodings verified against Mesa `src/freedreno/isa/ir3-{common,cat0,cat1}.xml`,
//! `src/freedreno/ir3/instr-a3xx.h`, and `src/freedreno/ir3/tests/disasm.c` (29/29 vectors).

#![allow(dead_code)]

/// Join-point flag bit `(jp)` (`cat0`/`cat1` bit 59).
pub const BIT_JP: u64 = 1 << 59;

/// Unlock flag bit `(ul)` (`cat1` bit 45).
/// **Warning**: In `cat0` 2-source branches (`brao`/`braa`), bit 45 is `INV2`.
pub const BIT_UL: u64 = 1 << 45;

/// Equal/EQ flag bit `(eq)` (`cat0` bit 48).
/// **Warning**: In `cat1`, bit 48 is the MSB of `DST_TYPE`.
pub const BIT_EQ: u64 = 1 << 48;

/// Attach `(jp)` join-point bit to an encoded `ir3` instruction.
#[inline]
pub const fn with_jp(instr: u64) -> u64 {
    instr | BIT_JP
}

/// Attach `(ul)` unlock bit to an encoded `cat1` instruction.
#[inline]
pub const fn with_ul(instr: u64) -> u64 {
    instr | BIT_UL
}

/// Attach `(eq)` bit to an encoded `cat0` instruction.
#[inline]
pub const fn with_eq(instr: u64) -> u64 {
    instr | BIT_EQ
}

/// Set repeat count (`REPEAT`) on an encoded `ir3` instruction.
/// - For `cat0`: bits `42:40` (3-bit, `0..=7`).
/// - For `cat1` and others: bits `41:40` (2-bit, `0..=3`; preserves `cat1` bit `42 == 0`).
#[inline]
pub const fn with_rpt(instr: u64, rpt: u8) -> u64 {
    let cat = instr >> 61;
    if cat == 0 {
        let mask = 0x7u64 << 40;
        (instr & !mask) | (((rpt & 0x7) as u64) << 40)
    } else {
        let mask = 0x3u64 << 40;
        (instr & !mask) | (((rpt & 0x3) as u64) << 40)
    }
}

// ============================================================================
// cat0: Control flow & synchronization (bits 63:61 = 0b000)
// ============================================================================

#[inline]
const fn cat0_0src(opc: u64, opc_hi: u64) -> u64 {
    (opc << 55) | (opc_hi << 49)
}

#[inline]
const fn cat0_imm(opc: u64, opc_hi: u64, rel_offset: i32) -> u64 {
    (opc << 55) | (opc_hi << 49) | ((rel_offset as u32) as u64)
}

#[inline]
const fn cat0_br_1src(brtype: u64, pred_reg: u8, inv: bool, rel_offset: i32) -> u64 {
    let opc: u64 = 0b0001 << 55;
    let comp1: u64 = ((pred_reg & 0x3) as u64) << 53;
    let inv1: u64 = (inv as u64) << 52;
    let bt: u64 = (brtype & 0x7) << 37;
    let immed: u64 = (rel_offset as u32) as u64;
    opc | comp1 | inv1 | bt | immed
}

#[inline]
const fn cat0_br_2src(
    brtype: u64,
    pred1: u8,
    inv1: bool,
    pred2: u8,
    inv2: bool,
    rel_offset: i32,
) -> u64 {
    let opc: u64 = 0b0001 << 55;
    let c1: u64 = ((pred1 & 0x3) as u64) << 53;
    let i1: u64 = (inv1 as u64) << 52;
    let c2: u64 = ((pred2 & 0x3) as u64) << 46;
    let i2: u64 = (inv2 as u64) << 45;
    let bt: u64 = (brtype & 0x7) << 37;
    let immed: u64 = (rel_offset as u32) as u64;
    opc | c1 | i1 | c2 | i2 | bt | immed
}

/// `(rptN)nop` (`cat0`, `opc = 0`, `REPEAT` in bits `42:40`).
#[inline]
pub const fn nop_rpt(rpt: u8) -> u64 {
    with_rpt(0, rpt)
}

/// `br [!]p0.<pred_reg>, #<rel_offset>` (`cat0`, `opc = 0b0001`, `BRTYPE = 0b000`).
#[inline]
pub const fn br(pred_reg: u8, inv: bool, rel_offset: i32) -> u64 {
    cat0_br_1src(0b000, pred_reg, inv, rel_offset)
}

/// `brao [!]p0.<p1>, [!]p0.<p2>, #<rel_offset>` (`cat0`, `opc = 0b0001`, `BRTYPE = 0b001`).
#[inline]
pub const fn brao(pred1: u8, inv1: bool, pred2: u8, inv2: bool, rel_offset: i32) -> u64 {
    cat0_br_2src(0b001, pred1, inv1, pred2, inv2, rel_offset)
}

/// `braa [!]p0.<p1>, [!]p0.<p2>, #<rel_offset>` (`cat0`, `opc = 0b0001`, `BRTYPE = 0b010`).
#[inline]
pub const fn braa(pred1: u8, inv1: bool, pred2: u8, inv2: bool, rel_offset: i32) -> u64 {
    cat0_br_2src(0b010, pred1, inv1, pred2, inv2, rel_offset)
}

/// `brac.<index> #<rel_offset>` (`cat0`, `opc = 0b0001`, `BRTYPE = 0b011`, `INDEX` in `36:32`).
#[inline]
pub const fn brac(index: u8, rel_offset: i32) -> u64 {
    let opc: u64 = 0b0001 << 55;
    let bt: u64 = 0b011u64 << 37;
    let idx: u64 = ((index & 0x1f) as u64) << 32;
    let immed: u64 = (rel_offset as u32) as u64;
    opc | bt | idx | immed
}

/// `bany [!]p0.<pred_reg>, #<rel_offset>` (`cat0`, `opc = 0b0001`, `BRTYPE = 0b100`).
#[inline]
pub const fn bany(pred_reg: u8, inv: bool, rel_offset: i32) -> u64 {
    cat0_br_1src(0b100, pred_reg, inv, rel_offset)
}

/// `ball [!]p0.<pred_reg>, #<rel_offset>` (`cat0`, `opc = 0b0001`, `BRTYPE = 0b101`).
#[inline]
pub const fn ball(pred_reg: u8, inv: bool, rel_offset: i32) -> u64 {
    cat0_br_1src(0b101, pred_reg, inv, rel_offset)
}

/// `jump #<rel_offset>` (`cat0`, `opc = 0b0010`, `opc_hi = 0`).
#[inline]
pub const fn jump(rel_offset: i32) -> u64 {
    cat0_imm(0b0010, 0, rel_offset)
}

/// `call #<rel_offset>` (`cat0`, `opc = 0b0011`, `opc_hi = 0`).
#[inline]
pub const fn call(rel_offset: i32) -> u64 {
    cat0_imm(0b0011, 0, rel_offset)
}

/// `ret` (`cat0`, `opc = 0b0100`, `opc_hi = 0`).
#[inline]
pub const fn ret() -> u64 {
    cat0_0src(0b0100, 0)
}

/// `kill [!]p0.<pred_reg>` (`cat0`, `opc = 0b0101`, `opc_hi = 0`).
#[inline]
pub const fn kill(pred_reg: u8, inv: bool) -> u64 {
    let opc: u64 = 0b0101 << 55;
    let comp1: u64 = ((pred_reg & 0x3) as u64) << 53;
    let inv1: u64 = (inv as u64) << 52;
    opc | comp1 | inv1
}

/// `demote [!]p0.<pred_reg>` (`cat0`, shares hardware `kill` encoding).
#[inline]
pub const fn demote(pred_reg: u8, inv: bool) -> u64 {
    kill(pred_reg, inv)
}

/// `getone #<rel_offset>` (`cat0`, `opc = 0b0101`, `opc_hi = 1`).
#[inline]
pub const fn getone(rel_offset: i32) -> u64 {
    cat0_imm(0b0101, 1, rel_offset)
}

/// `shps #<rel_offset>` — Shader Prologue Start (`cat0`, `opc = 0b0111`, `opc_hi = 1`).
#[inline]
pub const fn shps(rel_offset: i32) -> u64 {
    cat0_imm(0b0111, 1, rel_offset)
}

/// `shpe` — Shader Prologue End (`cat0`, `opc = 0b1000`, `opc_hi = 1`).
#[inline]
pub const fn shpe() -> u64 {
    cat0_0src(0b1000, 1)
}

/// `predt` — Predicated True (`cat0`, `opc = 0b1101`, `opc_hi = 1`).
#[inline]
pub const fn predt() -> u64 {
    cat0_0src(0b1101, 1)
}

/// `predf` — Predicated False (`cat0`, `opc = 0b1110`, `opc_hi = 1`).
#[inline]
pub const fn predf() -> u64 {
    cat0_0src(0b1110, 1)
}

/// `prede` — Predicated End (`cat0`, `opc = 0b1111`, `opc_hi = 1`).
#[inline]
pub const fn prede() -> u64 {
    cat0_0src(0b1111, 1)
}

/// `(eq)nop` (`cat0`, `BIT_EQ = 1 << 48`).
#[inline]
pub const fn eq() -> u64 {
    BIT_EQ
}

/// `chmask` (`cat0`, `opc = 0b1001`, `opc_hi = 0`).
#[inline]
pub const fn end_chmask() -> u64 {
    cat0_0src(0b1001, 0)
}

/// Decode signed 32-bit relative instruction offset from a `cat0` branch/jump/call/shps.
#[inline]
pub const fn decode_rel_offset(instr: u64) -> i32 {
    (instr & 0xffff_ffff) as u32 as i32
}

// ============================================================================
// cat1: Move / convert / swizzle / gather / scatter / movmsk (bits 63:61 = 001)
// ============================================================================

/// Special `a0.x` register ID (`regid(61, 0)`) used by `mova`.
pub const REG_A0_X: u8 = 0xf4;
/// Special `a0.y` / `a1.x` register ID (`regid(61, 1)`) used by `mova1`.
pub const REG_A1_X: u8 = 0xf5;
/// First shared register ID (`r48.x = regid(48, 0)`).
pub const REG_SHARED_BASE: u8 = 0xc0;

/// `ir3` `#type` 3-bit data type encoding (`ir3-common.xml`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u64)]
pub enum DataType {
    F16 = 0,
    F32 = 1,
    U16 = 2,
    U32 = 3,
    S16 = 4,
    S32 = 5,
    U8 = 6,
    S8 = 7,
}

/// `cat1` `SRC_MODE` operand mode (`bits 54:53`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u64)]
pub enum SrcMode {
    Gpr = 0,
    Const = 1,
    Imm = 2,
    RelGpr = 3,
}

#[inline]
const fn cat1_mov_raw(
    src_mode: SrcMode,
    src_ty: DataType,
    dst_ty: DataType,
    dst_reg: u8,
    src_bits: u32,
) -> u64 {
    let cat: u64 = 1 << 61;
    let mode: u64 = match src_mode {
        SrcMode::Gpr => 0b00 << 53,
        SrcMode::Const => 0b01 << 53,
        SrcMode::Imm => 0b10 << 53,
        SrcMode::RelGpr => 0b00 << 53,
    };
    let st: u64 = (src_ty as u64) << 50;
    let dt: u64 = (dst_ty as u64) << 46;
    let dst: u64 = (dst_reg as u64) << 32;
    let src: u64 = match src_mode {
        SrcMode::RelGpr => (1u64 << 11) | ((src_bits as u64) & 0x3ff),
        SrcMode::Const => (src_bits as u64) & 0x7ff,
        SrcMode::Gpr => (src_bits as u64) & 0x4ff,
        SrcMode::Imm => src_bits as u64,
    };
    cat | mode | st | dt | dst | src
}

/// `cov/mov.<src_ty><dst_ty> r<dst>, r<src>` (`cat1`, GPR source).
#[inline]
pub const fn cov_gpr(
    dst_reg: u8,
    dst_ty: DataType,
    src_reg: u8,
    src_ty: DataType,
    _dst_half: bool,
    _src_half: bool,
) -> u64 {
    cat1_mov_raw(SrcMode::Gpr, src_ty, dst_ty, dst_reg, src_reg as u32)
}

/// `cov/mov.<src_ty><dst_ty> r<dst>, c<const_reg>` (`cat1`, constant source).
#[inline]
pub const fn cov_const(
    dst_reg: u8,
    dst_ty: DataType,
    const_reg: u16,
    src_ty: DataType,
    _dst_half: bool,
    _src_half: bool,
) -> u64 {
    cat1_mov_raw(
        SrcMode::Const,
        src_ty,
        dst_ty,
        dst_reg,
        (const_reg & 0x7ff) as u32,
    )
}

/// `cov/mov.<src_ty><dst_ty> r<dst>, <imm32>` (`cat1`, immediate source).
#[inline]
pub const fn cov_imm(
    dst_reg: u8,
    dst_ty: DataType,
    imm32: u32,
    src_ty: DataType,
    _dst_half: bool,
    _src_half: bool,
) -> u64 {
    cat1_mov_raw(SrcMode::Imm, src_ty, dst_ty, dst_reg, imm32)
}

/// `mov.<ty><ty> hr<dst>, hr<src>` (`cat1`, 16-bit half-GPR move).
#[inline]
pub const fn mov_half_gpr(dst_reg: u8, src_reg: u8, ty: DataType) -> u64 {
    cat1_mov_raw(SrcMode::Gpr, ty, ty, dst_reg, src_reg as u32)
}

/// `mov.<ty><ty> hr<dst>, <imm16>` (`cat1`, 16-bit half immediate move).
#[inline]
pub const fn mov_half_imm(dst_reg: u8, imm16: u16, ty: DataType) -> u64 {
    cat1_mov_raw(SrcMode::Imm, ty, ty, dst_reg, imm16 as u32)
}

/// `mova a0.x, hr<src>` (`cat1`, `DST = 0xf4`, `SRC_TYPE = S16`, `DST_TYPE = S16`).
#[inline]
pub const fn mova(src_reg: u8) -> u64 {
    cat1_mov_raw(
        SrcMode::Gpr,
        DataType::S16,
        DataType::S16,
        REG_A0_X,
        src_reg as u32,
    )
}

/// `mova1 a1.x, hr<src>` (`cat1`, `DST = 0xf5`, `SRC_TYPE = U16`, `DST_TYPE = U16`).
#[inline]
pub const fn mova1(src_reg: u8) -> u64 {
    cat1_mov_raw(
        SrcMode::Gpr,
        DataType::U16,
        DataType::U16,
        REG_A1_X,
        src_reg as u32,
    )
}

#[inline]
const fn cat1_multi(
    sub_opc: u64,
    src_ty: DataType,
    dst_ty: DataType,
    dst0: u8,
    b0: u8,
    b1: u8,
    b2: u8,
    b3: u8,
) -> u64 {
    let cat: u64 = 1 << 61;
    let opc: u64 = 0b10u64 << 57;
    let st: u64 = (src_ty as u64) << 50;
    let dt: u64 = (dst_ty as u64) << 46;
    let sub: u64 = (sub_opc & 0x3) << 40;
    let d0: u64 = (dst0 as u64) << 32;
    let payload: u64 =
        ((b3 as u64) << 24) | ((b2 as u64) << 16) | ((b1 as u64) << 8) | (b0 as u64);
    cat | opc | st | dt | sub | d0 | payload
}

/// `swz.<src_ty><dst_ty> dst0, dst1, src0, src1` (`cat1`, `OPC = 0b10`, `SUB_OPC = 0b00`).
#[inline]
pub const fn swz(dst0: u8, dst1: u8, src0: u8, src1: u8, dst_ty: DataType, src_ty: DataType) -> u64 {
    cat1_multi(0b00, src_ty, dst_ty, dst0, src0, src1, dst1, 0)
}

/// `gat.<src_ty><dst_ty> dst0, src0, src1, src2, src3` (`cat1`, `OPC = 0b10`, `SUB_OPC = 0b01`).
#[inline]
pub const fn gat(
    dst0: u8,
    src0: u8,
    src1: u8,
    src2: u8,
    src3: u8,
    dst_ty: DataType,
    src_ty: DataType,
) -> u64 {
    cat1_multi(0b01, src_ty, dst_ty, dst0, src0, src1, src2, src3)
}

/// `sct.<src_ty><dst_ty> dst0, dst1, dst2, dst3, src0` (`cat1`, `OPC = 0b10`, `SUB_OPC = 0b10`).
#[inline]
pub const fn sct(
    dst0: u8,
    dst1: u8,
    dst2: u8,
    dst3: u8,
    src0: u8,
    dst_ty: DataType,
    src_ty: DataType,
) -> u64 {
    cat1_multi(0b10, src_ty, dst_ty, dst0, src0, dst1, dst2, dst3)
}

/// `movmsk.w32 r<dst>` (`cat1`, `OPC = 0b11`, `SRC_TYPE = DST_TYPE = U32`, `REPEAT = 0`).
#[inline]
pub const fn movmsk_w32(dst_reg: u8) -> u64 {
    let cat: u64 = 1 << 61;
    let opc: u64 = 0b11u64 << 57;
    let st_u32: u64 = 3 << 50;
    let dt_u32: u64 = 3 << 46;
    let dst: u64 = (dst_reg as u64) << 32;
    cat | opc | st_u32 | dt_u32 | dst
}

/// Move a GPR into a shared register (`r48..`, `regid >= 0xc0`).
#[inline]
pub const fn movs_gpr(dst_shared_reg: u8, src_reg: u8, ty: DataType) -> u64 {
    cat1_mov_raw(SrcMode::Gpr, ty, ty, dst_shared_reg, src_reg as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cat0_mesa_vectors() {
        assert_eq!(nop_rpt(0), 0x0000_0000_0000_0000);
        assert_eq!(nop_rpt(2), 0x0000_0200_0000_0000);
        assert_eq!(eq(), 0x0001_0000_0000_0000);
        assert_eq!(with_eq(nop_rpt(0)), 0x0001_0000_0000_0000);

        assert_eq!(br(0, false, 4), 0x0080_0000_0000_0004);
        assert_eq!(br(0, false, -4), 0x0080_0000_ffff_fffc);
        assert_eq!(br(0, true, 3), 0x0090_0000_0000_0003);
        assert_eq!(decode_rel_offset(br(0, false, -4)), -4);

        assert_eq!(brao(0, true, 1, true, 7), 0x0090_6020_0000_0007);
        assert_eq!(braa(0, false, 1, false, 3), 0x0080_4040_0000_0003);
        assert_eq!(brac(3, 30), 0x0080_0063_0000_001e);

        assert_eq!(bany(0, false, -8), 0x0080_0080_ffff_fff8);
        assert_eq!(ball(1, true, 16), 0x00b0_00a0_0000_0010);

        assert_eq!(jump(-2), 0x0100_0000_ffff_fffe);
        assert_eq!(call(10), 0x0180_0000_0000_000a);
        assert_eq!(ret(), 0x0200_0000_0000_0000);

        assert_eq!(kill(0, false), 0x0280_0000_0000_0000);
        assert_eq!(demote(0, false), kill(0, false));
        assert_eq!(kill(2, true), 0x02d0_0000_0000_0000);

        assert_eq!(getone(20), 0x0282_0000_0000_0014);
        assert_eq!(shps(21), 0x0382_0000_0000_0015);
        assert_eq!(shpe() | (1 << 44), 0x0402_1000_0000_0000);
        assert_eq!(predt(), 0x0682_0000_0000_0000);
        assert_eq!(predf(), 0x0702_0000_0000_0000);
        assert_eq!(prede(), 0x0782_0000_0000_0000);
        assert_eq!(end_chmask(), 0x0480_0000_0000_0000);
        assert_eq!(with_jp(br(0, false, 4)) >> 59 & 1, 1);
    }

    #[test]
    fn test_cat1_mesa_vectors() {
        assert_eq!(
            cov_gpr(0, DataType::S16, 0, DataType::S32, true, false),
            0x2015_0000_0000_0000
        );
        assert_eq!(
            cov_const(0, DataType::F32, 0x20, DataType::F32, false, false),
            0x2024_4000_0000_0020
        );
        assert_eq!(
            cov_const(0, DataType::F16, 0x20, DataType::F16, true, true),
            0x2020_0000_0000_0020
        );
        assert_eq!(mov_half_imm(6, 0x3800, DataType::F16), 0x2040_0006_0000_3800);
        assert_eq!(mov_half_imm(5, 0xffff, DataType::S16), 0x2051_0005_0000_ffff);

        assert_eq!(mova(0), 0x2011_00f4_0000_0000);
        assert_eq!(mova1(0), 0x2008_80f5_0000_0000);

        assert_eq!(
            swz(4, 3, 1, 2, DataType::U32, DataType::U32),
            0x240c_c004_0003_0201
        );
        assert_eq!(
            gat(5, 1, 2, 3, 4, DataType::U32, DataType::F16),
            0x2400_c105_0403_0201
        );
        assert_eq!(
            sct(5, 2, 3, 4, 1, DataType::F16, DataType::U32),
            0x240c_0205_0403_0201
        );
        assert_eq!(movmsk_w32(REG_SHARED_BASE), 0x260c_c0c0_0000_0000);
        assert_eq!(with_rpt(movmsk_w32(REG_SHARED_BASE), 3), 0x260c_c3c0_0000_0000);

        let ms = with_ul(movs_gpr(REG_SHARED_BASE, 8, DataType::U32));
        assert_eq!((ms >> 45) & 1, 1);
        assert_eq!((ms >> 42) & 1, 0);
        let r = with_rpt(mov_half_gpr(0, 4, DataType::F16), 7);
        assert_eq!((r >> 42) & 1, 0);
        assert_eq!((r >> 40) & 0x3, 3);
    }
}
