//! Canonical `GLSL.std.450` opcode constants and Adreno 825 (Gen8 / `gen8_6_0`)
//! `ir3` ALU & SFU math lowering helpers.
//!
//! Harmonized directly with `a825_ir3::{alu, cat01}` — zero duplicate encoders.
//! **Hardware math note**: Adreno `cat4` `sin.f` and `cos.f` take **turns** (`rad / 2π`).

#![allow(dead_code)]

use a825_ir3::alu::{cat2_full, cat4_encode, Cat2ExtOp, Cat4Op, SrcMod};
use a825_ir3::cat01::{cov_gpr, DataType};
use a825_ir3::{
    cat2, cmps_u, mad_f32, mov_f32_gpr, mov_f32_imm, mov_u32_gpr, mov_u32_imm, nop, sel_b32,
    with_ss, Cat2Op, Cat3Src, CmpCond, MultiSrc,
};

// Canonical GLSL.std.450 Extended Instruction Set Opcodes
pub const GLSL_ROUND: u32 = 1;
pub const ROUND_EVEN: u32 = 2;
pub const TRUNC: u32 = 3;
pub const FABS: u32 = 4;
pub const SABS: u32 = 5;
pub const FSIGN: u32 = 6;
pub const SSIGN: u32 = 7;
pub const FLOOR: u32 = 8;
pub const CEIL: u32 = 9;
pub const FRACT: u32 = 10;
pub const RADIANS: u32 = 11;
pub const DEGREES: u32 = 12;
pub const SIN: u32 = 13;
pub const COS: u32 = 14;
pub const TAN: u32 = 15;
pub const ASIN: u32 = 16;
pub const ACOS: u32 = 17;
pub const ATAN: u32 = 18;
pub const ATAN2: u32 = 25;
pub const POW: u32 = 26;
pub const EXP: u32 = 27;
pub const LOG: u32 = 28;
pub const EXP2: u32 = 29;
pub const LOG2: u32 = 30;
pub const SQRT: u32 = 31;
pub const INVERSE_SQRT: u32 = 32;
pub const DETERMINANT: u32 = 33;
pub const MATRIX_INVERSE: u32 = 34;
pub const FMIN: u32 = 37;
pub const UMIN: u32 = 38;
pub const SMIN: u32 = 39;
pub const FMAX: u32 = 40;
pub const UMAX: u32 = 41;
pub const SMAX: u32 = 42;
pub const FCLAMP: u32 = 43;
pub const UCLAMP: u32 = 44;
pub const SCLAMP: u32 = 45;
pub const FMIX: u32 = 46;
pub const STEP: u32 = 48;
pub const SMOOTH_STEP: u32 = 49;
pub const FMA: u32 = 50;
pub const PACK_HALF_2X16: u32 = 58;
pub const UNPACK_HALF_2X16: u32 = 62;
pub const LENGTH: u32 = 66;
pub const DISTANCE: u32 = 67;
pub const CROSS: u32 = 68;
pub const NORMALIZE: u32 = 69;
pub const FACE_FORWARD: u32 = 70;
pub const REFLECT: u32 = 71;
pub const REFRACT: u32 = 72;

pub const INV_TWO_PI: f32 = 1.0 / (2.0 * core::f32::consts::PI);
pub const LOG2_E: f32 = core::f32::consts::LOG2_E;
pub const LN_2: f32 = core::f32::consts::LN_2;
pub const DEG_TO_RAD: f32 = core::f32::consts::PI / 180.0;
pub const RAD_TO_DEG: f32 = 180.0 / core::f32::consts::PI;

/// Lowers SPIR-V ALU & `GLSL.std.450` math operations into Adreno 825 `ir3` `u64` words.
pub struct AluLowerer {
    pub code: Vec<u64>,
    scratch_base: u8,
    scratch_limit: u8,
    scratch_cursor: u8,
    ss_pending: bool,
}

impl AluLowerer {
    pub fn new(scratch_base: u8, scratch_limit: u8) -> Self {
        assert!(scratch_base < scratch_limit, "scratch pool must be non-empty");
        Self {
            code: Vec::new(),
            scratch_base,
            scratch_limit,
            scratch_cursor: scratch_base,
            ss_pending: false,
        }
    }

    #[inline]
    pub fn alloc_scratch(&mut self) -> u8 {
        let r = self.scratch_cursor;
        self.scratch_cursor += 1;
        if self.scratch_cursor >= self.scratch_limit {
            self.scratch_cursor = self.scratch_base;
        }
        r
    }

    #[inline]
    pub fn reset_scratch(&mut self) {
        self.scratch_cursor = self.scratch_base;
    }

    #[inline]
    fn push(&mut self, instr: u64) {
        if self.ss_pending {
            self.code.push(with_ss(instr));
            self.ss_pending = false;
        } else {
            self.code.push(instr);
        }
    }

    #[inline]
    fn push_sfu(&mut self, op: Cat4Op, dst: u8, src: MultiSrc) {
        // Adreno ir3 requires 6 cycles between cat1-3 ALU producer and cat4 SFU consumer
        // (see Mesa ir3_delay.c:64). Emit (rpt5)nop before cat4 to guarantee ALU->SFU readiness.
        self.push(a825_ir3::cat01::nop_rpt(5));
        self.push(cat4_encode(op, dst, false, false, src, SrcMod::None));
        self.ss_pending = true;
    }

    #[inline]
    pub fn has_ss_pending(&self) -> bool {
        self.ss_pending
    }

    pub fn flush_ss(&mut self) {
        if self.ss_pending {
            self.code.push(with_ss(nop()));
            self.ss_pending = false;
        }
    }

    pub fn mov_f32(&mut self, dst: u8, src: u8) {
        self.push(mov_f32_gpr(dst, src));
    }
    pub fn mov_u32(&mut self, dst: u8, src: u8) {
        self.push(mov_u32_gpr(dst, src));
    }

    pub fn fadd(&mut self, dst: u8, a: u8, b: u8) {
        self.push(cat2(Cat2Op::AddF, dst, MultiSrc::Gpr(a), MultiSrc::Gpr(b)));
    }
    pub fn fsub(&mut self, dst: u8, a: u8, b: u8) {
        self.push(cat2_full(
            Cat2ExtOp::AddF,
            dst,
            false,
            false,
            false,
            None,
            MultiSrc::Gpr(a),
            SrcMod::None,
            MultiSrc::Gpr(b),
            SrcMod::Neg,
        ));
    }
    pub fn fmul(&mut self, dst: u8, a: u8, b: u8) {
        self.push(cat2(Cat2Op::MulF, dst, MultiSrc::Gpr(a), MultiSrc::Gpr(b)));
    }
    pub fn fdiv(&mut self, dst: u8, a: u8, b: u8) {
        let t = self.alloc_scratch();
        self.rcp(t, b);
        self.fmul(dst, a, t);
    }
    pub fn fneg(&mut self, dst: u8, a: u8) {
        self.push(cat2_full(
            Cat2ExtOp::AbsNegF,
            dst,
            false,
            false,
            false,
            None,
            MultiSrc::Gpr(a),
            SrcMod::Neg,
            MultiSrc::Gpr(0),
            SrcMod::None,
        ));
    }
    pub fn fabs(&mut self, dst: u8, a: u8) {
        self.push(cat2_full(
            Cat2ExtOp::AbsNegF,
            dst,
            false,
            false,
            false,
            None,
            MultiSrc::Gpr(a),
            SrcMod::Abs,
            MultiSrc::Gpr(0),
            SrcMod::None,
        ));
    }
    pub fn fmod(&mut self, dst: u8, a: u8, b: u8) {
        let q = self.alloc_scratch();
        let neg_b = self.alloc_scratch();
        self.fdiv(q, a, b);
        self.floor(q, q);
        self.fneg(neg_b, b);
        self.fma(dst, q, neg_b, a);
    }
    pub fn fma(&mut self, dst: u8, a: u8, b: u8, c: u8) {
        self.push(mad_f32(dst, Cat3Src::Gpr(a), b, Cat3Src::Gpr(c)));
    }
    pub fn iadd(&mut self, dst: u8, a: u8, b: u8) {
        self.push(cat2(Cat2Op::AddU, dst, MultiSrc::Gpr(a), MultiSrc::Gpr(b)));
    }
    pub fn isub(&mut self, dst: u8, a: u8, b: u8) {
        self.push(cat2(Cat2Op::SubU, dst, MultiSrc::Gpr(a), MultiSrc::Gpr(b)));
    }
    pub fn imul(&mut self, dst: u8, a: u8, b: u8) {
        self.push(cat2(Cat2Op::MullU, dst, MultiSrc::Gpr(a), MultiSrc::Gpr(b)));
    }
    pub fn imul_u24(&mut self, dst: u8, a: u8, b: u8) {
        self.push(cat2(Cat2Op::MulU24, dst, MultiSrc::Gpr(a), MultiSrc::Gpr(b)));
    }

    pub fn fmin(&mut self, dst: u8, a: u8, b: u8) {
        self.push(cat2(Cat2Op::MinF, dst, MultiSrc::Gpr(a), MultiSrc::Gpr(b)));
    }
    pub fn fmax(&mut self, dst: u8, a: u8, b: u8) {
        self.push(cat2(Cat2Op::MaxF, dst, MultiSrc::Gpr(a), MultiSrc::Gpr(b)));
    }
    pub fn umin(&mut self, dst: u8, a: u8, b: u8) {
        self.push(cat2(Cat2Op::MinU, dst, MultiSrc::Gpr(a), MultiSrc::Gpr(b)));
    }
    pub fn umax(&mut self, dst: u8, a: u8, b: u8) {
        self.push(cat2(Cat2Op::MaxU, dst, MultiSrc::Gpr(a), MultiSrc::Gpr(b)));
    }
    pub fn smin(&mut self, dst: u8, a: u8, b: u8) {
        self.push(cat2(Cat2Op::MinS, dst, MultiSrc::Gpr(a), MultiSrc::Gpr(b)));
    }
    pub fn smax(&mut self, dst: u8, a: u8, b: u8) {
        self.push(cat2(Cat2Op::MaxS, dst, MultiSrc::Gpr(a), MultiSrc::Gpr(b)));
    }
    pub fn fclamp(&mut self, dst: u8, x: u8, min_val: u8, max_val: u8) {
        let t = self.alloc_scratch();
        self.fmax(t, x, min_val);
        self.fmin(dst, t, max_val);
    }
    pub fn floor(&mut self, dst: u8, x: u8) {
        self.push(cat2_full(
            Cat2ExtOp::FloorF, dst, false, false, false, None,
            MultiSrc::Gpr(x), SrcMod::None, MultiSrc::Gpr(0), SrcMod::None,
        ));
    }
    pub fn ceil(&mut self, dst: u8, x: u8) {
        self.push(cat2_full(
            Cat2ExtOp::CeilF, dst, false, false, false, None,
            MultiSrc::Gpr(x), SrcMod::None, MultiSrc::Gpr(0), SrcMod::None,
        ));
    }
    pub fn round_even(&mut self, dst: u8, x: u8) {
        self.push(cat2_full(
            Cat2ExtOp::RndneF, dst, false, false, false, None,
            MultiSrc::Gpr(x), SrcMod::None, MultiSrc::Gpr(0), SrcMod::None,
        ));
    }
    pub fn trunc(&mut self, dst: u8, x: u8) {
        self.push(cat2_full(
            Cat2ExtOp::TruncF, dst, false, false, false, None,
            MultiSrc::Gpr(x), SrcMod::None, MultiSrc::Gpr(0), SrcMod::None,
        ));
    }
    pub fn fract(&mut self, dst: u8, x: u8) {
        let fl = self.alloc_scratch();
        self.floor(fl, x);
        self.fsub(dst, x, fl);
    }
    pub fn radians(&mut self, dst: u8, deg: u8) {
        let k = self.alloc_scratch();
        self.push(mov_f32_imm(k, DEG_TO_RAD));
        self.fmul(dst, deg, k);
    }
    pub fn degrees(&mut self, dst: u8, rad: u8) {
        let k = self.alloc_scratch();
        self.push(mov_f32_imm(k, RAD_TO_DEG));
        self.fmul(dst, rad, k);
    }

    pub fn rcp(&mut self, dst: u8, x: u8) {
        self.push_sfu(Cat4Op::Rcp, dst, MultiSrc::Gpr(x));
    }
    pub fn inversesqrt(&mut self, dst: u8, x: u8) {
        self.push_sfu(Cat4Op::Rsq, dst, MultiSrc::Gpr(x));
    }
    pub fn sqrt(&mut self, dst: u8, x: u8) {
        self.push_sfu(Cat4Op::Sqrt, dst, MultiSrc::Gpr(x));
    }
    pub fn log2(&mut self, dst: u8, x: u8) {
        self.push_sfu(Cat4Op::Log2, dst, MultiSrc::Gpr(x));
    }
    pub fn exp2(&mut self, dst: u8, x: u8) {
        self.push_sfu(Cat4Op::Exp2, dst, MultiSrc::Gpr(x));
    }
    pub fn pow(&mut self, dst: u8, x: u8, y: u8) {
        let lg = self.alloc_scratch();
        let prod = self.alloc_scratch();
        self.log2(lg, x);
        self.fmul(prod, y, lg);
        self.exp2(dst, prod);
    }
    pub fn exp(&mut self, dst: u8, x: u8) {
        let k = self.alloc_scratch();
        let scaled = self.alloc_scratch();
        self.push(mov_f32_imm(k, LOG2_E));
        self.fmul(scaled, x, k);
        self.exp2(dst, scaled);
    }
    pub fn log(&mut self, dst: u8, x: u8) {
        let lg = self.alloc_scratch();
        let k = self.alloc_scratch();
        self.log2(lg, x);
        self.push(mov_f32_imm(k, LN_2));
        self.fmul(dst, lg, k);
    }
    /// `sin(rad)` — Adreno `cat4` `sin.f` takes turns (`rad / 2π`).
    pub fn sin(&mut self, dst: u8, rad: u8) {
        let k = self.alloc_scratch();
        let turns = self.alloc_scratch();
        self.push(mov_f32_imm(k, INV_TWO_PI));
        self.fmul(turns, rad, k);
        self.push_sfu(Cat4Op::Sin, dst, MultiSrc::Gpr(turns));
    }
    /// `cos(rad)` — Adreno `cat4` `cos.f` takes turns (`rad / 2π`).
    pub fn cos(&mut self, dst: u8, rad: u8) {
        let k = self.alloc_scratch();
        let turns = self.alloc_scratch();
        self.push(mov_f32_imm(k, INV_TWO_PI));
        self.fmul(turns, rad, k);
        self.push_sfu(Cat4Op::Cos, dst, MultiSrc::Gpr(turns));
    }
    pub fn tan(&mut self, dst: u8, rad: u8) {
        let s = self.alloc_scratch();
        let c = self.alloc_scratch();
        self.sin(s, rad);
        self.cos(c, rad);
        self.fdiv(dst, s, c);
    }

    pub fn select(&mut self, dst: u8, cond: u8, true_val: u8, false_val: u8) {
        self.push(sel_b32(dst, Cat3Src::Gpr(true_val), cond, Cat3Src::Gpr(false_val)));
    }

    pub fn fsign(&mut self, dst: u8, x: u8) {
        let r_zero = self.alloc_scratch();
        let r_one = self.alloc_scratch();
        let r_neg1 = self.alloc_scratch();
        let cond = self.alloc_scratch();
        self.push(mov_f32_imm(r_zero, 0.0));
        self.push(mov_f32_imm(r_one, 1.0));
        self.push(mov_f32_imm(r_neg1, -1.0));
        self.cmps_f(CmpCond::Gt, cond, x, r_zero);
        self.select(dst, cond, r_one, r_zero);
        self.cmps_f(CmpCond::Lt, cond, x, r_zero);
        self.select(dst, cond, r_neg1, dst);
    }
    pub fn cmps_u(&mut self, cond: CmpCond, dst: u8, a: u8, b: u8) {
        self.push(cmps_u(cond, dst, MultiSrc::Gpr(a), MultiSrc::Gpr(b)));
    }
    pub fn cmps_f(&mut self, cond: CmpCond, dst: u8, a: u8, b: u8) {
        self.push(cat2_full(
            Cat2ExtOp::CmpsF, dst, false, false, false, Some(cond),
            MultiSrc::Gpr(a), SrcMod::None, MultiSrc::Gpr(b), SrcMod::None,
        ));
    }

    pub fn dot2(&mut self, dst: u8, a: [u8; 2], b: [u8; 2]) {
        let t = self.alloc_scratch();
        self.fmul(t, a[0], b[0]);
        self.fma(dst, a[1], b[1], t);
    }
    pub fn dot3(&mut self, dst: u8, a: [u8; 3], b: [u8; 3]) {
        let t = self.alloc_scratch();
        self.fmul(t, a[0], b[0]);
        self.fma(t, a[1], b[1], t);
        self.fma(dst, a[2], b[2], t);
    }
    pub fn dot4(&mut self, dst: u8, a: [u8; 4], b: [u8; 4]) {
        let t = self.alloc_scratch();
        self.fmul(t, a[0], b[0]);
        self.fma(t, a[1], b[1], t);
        self.fma(t, a[2], b[2], t);
        self.fma(dst, a[3], b[3], t);
    }
    pub fn mat4_mul_vec4(&mut self, dst: [u8; 4], cols: [[u8; 4]; 4], v: [u8; 4]) {
        for r in 0..4 {
            let t = self.alloc_scratch();
            self.fmul(t, cols[0][r], v[0]);
            self.fma(t, cols[1][r], v[1], t);
            self.fma(t, cols[2][r], v[2], t);
            self.fma(dst[r], cols[3][r], v[3], t);
        }
    }
    pub fn cross(&mut self, dst: [u8; 3], a: [u8; 3], b: [u8; 3]) {
        for i in 0..3 {
            let j = (i + 1) % 3;
            let k = (i + 2) % 3;
            let p1 = self.alloc_scratch();
            let p2 = self.alloc_scratch();
            self.fmul(p1, a[j], b[k]);
            self.fmul(p2, a[k], b[j]);
            self.fsub(dst[i], p1, p2);
        }
    }
    pub fn normalize3(&mut self, dst: [u8; 3], v: [u8; 3]) {
        let d = self.alloc_scratch();
        let inv = self.alloc_scratch();
        self.dot3(d, v, v);
        self.inversesqrt(inv, d);
        for i in 0..3 {
            self.fmul(dst[i], v[i], inv);
        }
    }
    pub fn fmix(&mut self, dst: u8, a: u8, b: u8, t: u8) {
        let diff = self.alloc_scratch();
        self.fsub(diff, b, a);
        self.fma(dst, diff, t, a);
    }
    pub fn step(&mut self, dst: u8, edge: u8, x: u8) {
        let cmp = self.alloc_scratch();
        let zero = self.alloc_scratch();
        let one = self.alloc_scratch();
        self.cmps_f(CmpCond::Lt, cmp, x, edge);
        self.push(mov_f32_imm(zero, 0.0));
        self.push(mov_f32_imm(one, 1.0));
        self.select(dst, cmp, zero, one);
    }
    pub fn smoothstep(&mut self, dst: u8, e0: u8, e1: u8, x: u8) {
        let zero = self.alloc_scratch();
        let one = self.alloc_scratch();
        let two = self.alloc_scratch();
        let three = self.alloc_scratch();
        let num = self.alloc_scratch();
        let den = self.alloc_scratch();
        let t = self.alloc_scratch();
        let t2 = self.alloc_scratch();
        let neg2 = self.alloc_scratch();
        let poly = self.alloc_scratch();
        self.push(mov_f32_imm(zero, 0.0));
        self.push(mov_f32_imm(one, 1.0));
        self.push(mov_f32_imm(two, 2.0));
        self.push(mov_f32_imm(three, 3.0));
        self.fsub(num, x, e0);
        self.fsub(den, e1, e0);
        self.fdiv(t, num, den);
        self.fclamp(t, t, zero, one);
        self.fmul(t2, t, t);
        self.fneg(neg2, two);
        self.fma(poly, neg2, t, three);
        self.fmul(dst, t2, poly);
    }
    pub fn cov_f32_to_s32(&mut self, dst: u8, src: u8) {
        self.push(cov_gpr(dst, DataType::S32, src, DataType::F32, false, false));
    }
    pub fn cov_s32_to_f32(&mut self, dst: u8, src: u8) {
        self.push(cov_gpr(dst, DataType::F32, src, DataType::S32, false, false));
    }
    pub fn cov_u32_to_f32(&mut self, dst: u8, src: u8) {
        self.push(cov_gpr(dst, DataType::F32, src, DataType::U32, false, false));
    }
    pub fn pack_half_2x16(&mut self, dst: u8, x: u8, y: u8) {
        let hx = self.alloc_scratch();
        let hy = self.alloc_scratch();
        let mask = self.alloc_scratch();
        let lo = self.alloc_scratch();
        let hi = self.alloc_scratch();
        self.push(cov_gpr(hx, DataType::F16, x, DataType::F32, true, false));
        self.push(cov_gpr(hy, DataType::F16, y, DataType::F32, true, false));
        self.push(mov_u32_imm(mask, 0xffff));
        self.push(cat2(Cat2Op::AndB, lo, MultiSrc::Gpr(hx), MultiSrc::Gpr(mask)));
        self.push(cat2(Cat2Op::ShlB, hi, MultiSrc::Gpr(hy), MultiSrc::Imm11(16)));
        self.push(cat2(Cat2Op::OrB, dst, MultiSrc::Gpr(lo), MultiSrc::Gpr(hi)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use a825_ir3::BIT_SS;

    #[test]
    fn test_dot4_mat4_normalize_sin_pow_smoothstep() {
        let mut lo = AluLowerer::new(32, 64);
        lo.dot4(0, [4, 5, 6, 7], [8, 9, 10, 11]);
        assert_eq!(lo.code.len(), 4);

        lo.code.clear();
        lo.mat4_mul_vec4([0, 1, 2, 3], [[4, 5, 6, 7], [8, 9, 10, 11], [12, 13, 14, 15], [16, 17, 18, 19]], [20, 21, 22, 23]);
        assert_eq!(lo.code.len(), 16);

        lo.code.clear();
        lo.normalize3([0, 1, 2], [4, 5, 6]);
        assert!(lo.code.iter().any(|&w| (w >> 61) == 4 && ((w >> 53) & 0x3f) == Cat4Op::Rsq as u64));
        assert!(lo.code.iter().any(|&w| (w & BIT_SS) != 0));

        lo.code.clear();
        lo.sin(0, 4);
        assert!(lo.code.iter().any(|&w| (w as u32) == INV_TWO_PI.to_bits()));
        assert!(lo.code.iter().any(|&w| (w >> 61) == 4 && ((w >> 53) & 0x3f) == Cat4Op::Sin as u64));

        lo.code.clear();
        lo.pow(0, 4, 5);
        assert!(lo.code.iter().any(|&w| (w >> 61) == 4 && ((w >> 53) & 0x3f) == Cat4Op::Log2 as u64));
        assert!(lo.code.iter().any(|&w| (w >> 61) == 4 && ((w >> 53) & 0x3f) == Cat4Op::Exp2 as u64));

        lo.code.clear();
        lo.smoothstep(0, 4, 5, 6);
        assert!(!lo.code.is_empty());
    }
}
