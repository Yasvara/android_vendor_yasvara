//! Extended Adreno Gen8 (`a825` / `gen8_6_0`) `ir3` ALU (`cat2`), 3-source (`cat3`),
//! and SFU transcendental (`cat4`) encoders.
//!
//! Zero external dependencies (`core` only, Rust 2021). Matches `crate::{MultiSrc, Cat3Src, CmpCond, BIT_SS}`.

#![allow(dead_code)]

use crate::{Cat3Src, CmpCond, MultiSrc, BIT_SS};

/// Predicate register `p0.x` = `regid(62, 0)`.
pub const REG_P0_X: u8 = 62 * 4;

/// Source operand modifier bits `(neg, abs)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum SrcMod {
    None = 0b00,
    Neg = 0b01,
    Abs = 0b10,
    AbsNeg = 0b11,
}

impl SrcMod {
    #[inline]
    pub const fn neg(self) -> bool {
        (self as u8 & 0b01) != 0
    }

    #[inline]
    pub const fn abs(self) -> bool {
        (self as u8 & 0b10) != 0
    }
}

/// Extended `cat2` 2-source ALU opcodes (`bits 58:53`, from Mesa `instr-a3xx.h`).
/// `FlatB` encodes as `BaryF` (`57`) with `flat_bit` (bit `50`) set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u64)]
pub enum Cat2ExtOp {
    AddF = 0,
    MinF = 1,
    MaxF = 2,
    MulF = 3,
    SignF = 4,
    CmpsF = 5,
    AbsNegF = 6,
    CmpvF = 7,
    FloorF = 9,
    CeilF = 10,
    RndneF = 11,
    RndazF = 12,
    TruncF = 13,
    AddU = 16,
    AddS = 17,
    SubU = 18,
    SubS = 19,
    CmpsU = 20,
    CmpsS = 21,
    MinU = 22,
    MinS = 23,
    MaxU = 24,
    MaxS = 25,
    AbsNegS = 26,
    AndB = 28,
    OrB = 29,
    NotB = 30,
    XorB = 31,
    CmpvU = 33,
    CmpvS = 34,
    MulU24 = 48,
    MulS24 = 49,
    Mulli = 50,
    BfrevB = 51,
    ClzS = 52,
    ClzB = 53,
    ShlB = 54,
    ShrB = 55,
    AshrB = 56,
    BaryF = 57,
    CbitaB = 60,
    CbitsB = 61,
    FlatB = 64,
}

/// Full `cat2` encoder supporting half-precision, `(sat)`, `(ei)`, `CmpCond`,
/// source `(neg)`/`(abs)` modifiers, and predicate destination (`REG_P0_X`).
#[inline]
#[allow(clippy::too_many_arguments)]
pub const fn cat2_full(
    op: Cat2ExtOp,
    dst: u8,
    dst_half: bool,
    sat: bool,
    ei: bool,
    cond: Option<CmpCond>,
    src0: MultiSrc,
    src0_mod: SrcMod,
    src1: MultiSrc,
    src1_mod: SrcMod,
) -> u64 {
    let cat: u64 = 2 << 61;
    let (opc_val, is_flat) = match op {
        Cat2ExtOp::FlatB => (57u64, true),
        other => (other as u64, false),
    };
    let opc: u64 = (opc_val & 0x3f) << 53;
    let full: u64 = if dst_half { 0 } else { 1 << 52 };
    let sat_bit: u64 = if sat { 1 << 51 } else { 0 };
    let cond_bits: u64 = match cond {
        Some(c) => (c as u64 & 0x7) << 48,
        None if is_flat => 1 << 50,
        None => 0,
    };
    let ei_bit: u64 = if ei { 1 << 47 } else { 0 };
    let dst_bits: u64 = (dst as u64) << 32;
    let s1_mod: u64 = (src1_mod as u64 & 0x3) << 30;
    let s0_mod: u64 = (src0_mod as u64 & 0x3) << 14;
    let s1_bits: u64 = (src1.encode() as u64) << 16;
    let s0_bits: u64 = src0.encode() as u64;
    cat | opc | full | sat_bit | cond_bits | ei_bit | dst_bits | s1_mod | s1_bits | s0_mod | s0_bits
}

/// `cat3` 3-source ALU opcodes (`bits 58:55`, from Mesa `instr-a3xx.h`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u64)]
pub enum Cat3Op {
    MadU16 = 0,
    MadshU16 = 1,
    MadS16 = 2,
    MadshM16 = 3,
    MadU24 = 4,
    MadS24 = 5,
    MadF16 = 6,
    MadF32 = 7,
    SelB16 = 8,
    SelB32 = 9,
    SelS16 = 10,
    SelS32 = 11,
    SelF16 = 12,
    SelF32 = 13,
    SadS16 = 14,
    SadS32 = 15,
    Shrm = 16,
    Shlm = 17,
    Shrg = 18,
    Shlg = 19,
    AndG = 20,
    Dp2Acc = 21,
    Dp4Acc = 22,
    Bfi = 24,
}

/// Encode a `cat3` 3-source instruction (`dst = op(src0, src1_gpr, src2)`).
#[inline]
#[allow(clippy::too_many_arguments)]
pub const fn cat3_encode(
    op: Cat3Op,
    dst: u8,
    sat: bool,
    src0: Cat3Src,
    src0_mod: SrcMod,
    src1: Cat3Src,
    src1_mod: SrcMod,
    src2: Cat3Src,
    src2_mod: SrcMod,
) -> u64 {
    let cat: u64 = 3 << 61;
    let opc: u64 = (op as u64 & 0x1f) << 55;
    let s1_bits: u64 = (src1.encode() as u64 & 0xff) << 47;
    let sat_bit: u64 = if sat { 1 << 46 } else { 0 };
    let dst_bits: u64 = (dst as u64) << 32;
    let s2_bits: u64 = (src2.encode() as u64) << 16;
    let s0_bits: u64 = src0.encode() as u64;
    let s2_neg: u64 = if src2_mod.neg() { 1 << 31 } else { 0 };
    let s1_neg: u64 = if src1_mod.neg() { 1 << 30 } else { 0 };
    let s0_neg: u64 = if src0_mod.neg() { 1 << 29 } else { 0 };
    cat | opc | s1_bits | sat_bit | dst_bits | s2_neg | s1_neg | s0_neg | s2_bits | s0_bits
}

/// `cat4` SFU transcendental hardware opcodes (`ir3-cat4.xml`, bits `58:53`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u64)]
pub enum Cat4Op {
    Rcp = 0,
    Rsq = 1,
    Log2 = 2,
    Exp2 = 3,
    Sin = 4,
    Cos = 5,
    Sqrt = 6,
}

/// Encode a `cat4` SFU transcendental instruction (`ir3-cat4.xml`).
#[inline]
pub const fn cat4_encode(
    op: Cat4Op,
    dst: u8,
    dst_half: bool,
    sat: bool,
    src: MultiSrc,
    src_mod: SrcMod,
) -> u64 {
    let cat: u64 = 4 << 61;
    let opc: u64 = (op as u64 & 0x3f) << 53;
    let full: u64 = if dst_half { 0 } else { 1 << 52 };
    let sat_bit: u64 = if sat { 1 << 51 } else { 0 };
    let dst_bits: u64 = (dst as u64) << 32;
    let mod_bits: u64 = (src_mod as u64 & 0x3) << 14;
    let src_bits: u64 = src.encode() as u64;
    cat | opc | full | sat_bit | dst_bits | mod_bits | src_bits
}

/// Encode a `cat4` SFU instruction with `(ss)` short-sync flag attached (`BIT_SS`).
#[inline]
pub const fn cat4_ss(
    op: Cat4Op,
    dst: u8,
    dst_half: bool,
    sat: bool,
    src: MultiSrc,
    src_mod: SrcMod,
) -> u64 {
    cat4_encode(op, dst, dst_half, sat, src, src_mod) | BIT_SS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_mad_f32_and_sel_b32() {
        let mad = cat3_encode(
            Cat3Op::MadF32,
            4,
            false,
            Cat3Src::Gpr(1),
            SrcMod::None,
            Cat3Src::Gpr(2),
            SrcMod::None,
            Cat3Src::Const(3),
            SrcMod::Neg,
        );
        assert_eq!(mad >> 61, 3);
        assert_eq!((mad >> 55) & 0x1f, Cat3Op::MadF32 as u64);
        assert_eq!((mad >> 47) & 0xff, 2);
        assert_eq!((mad >> 32) & 0xff, 4);
        assert_eq!((mad >> 31) & 1, 1);

        let sel = cat3_encode(
            Cat3Op::SelB32,
            8,
            false,
            Cat3Src::Gpr(1),
            SrcMod::None,
            Cat3Src::Gpr(0),
            SrcMod::None,
            Cat3Src::Gpr(2),
            SrcMod::None,
        );
        assert_eq!(sel >> 61, 3);
        assert_eq!((sel >> 55) & 0x1f, Cat3Op::SelB32 as u64);
    }

    #[test]
    fn test_cmps_f_lt_p0x() {
        let ins = cat2_full(
            Cat2ExtOp::CmpsF,
            REG_P0_X,
            false,
            false,
            false,
            Some(CmpCond::Lt),
            MultiSrc::Gpr(0),
            SrcMod::Abs,
            MultiSrc::Imm11(0),
            SrcMod::Neg,
        );
        assert_eq!(ins >> 61, 2);
        assert_eq!((ins >> 53) & 0x3f, Cat2ExtOp::CmpsF as u64);
        assert_eq!((ins >> 52) & 1, 1);
        assert_eq!((ins >> 48) & 7, CmpCond::Lt as u64);
        assert_eq!((ins >> 32) & 0xff, REG_P0_X as u64);
        assert_eq!((ins >> 14) & 0x3, SrcMod::Abs as u64);
        assert_eq!((ins >> 30) & 0x3, SrcMod::Neg as u64);
    }

    #[test]
    fn test_cat4_sfu_and_half_sat() {
        for op in [
            Cat4Op::Rcp,
            Cat4Op::Rsq,
            Cat4Op::Log2,
            Cat4Op::Exp2,
            Cat4Op::Sin,
            Cat4Op::Cos,
            Cat4Op::Sqrt,
        ] {
            let ins = cat4_ss(op, 5, true, true, MultiSrc::Gpr(1), SrcMod::AbsNeg);
            assert_eq!(ins >> 61, 4);
            assert_eq!((ins >> 53) & 0x3f, op as u64);
            assert_eq!((ins >> 52) & 1, 0);
            assert_eq!((ins >> 51) & 1, 1);
            assert_eq!(ins & BIT_SS, BIT_SS);
            assert_eq!((ins >> 14) & 0x3, SrcMod::AbsNeg as u64);
            assert_eq!((ins >> 32) & 0xff, 5);
        }
    }
}
