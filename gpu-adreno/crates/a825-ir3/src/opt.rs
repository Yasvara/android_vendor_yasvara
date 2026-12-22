//! Optimization passes, linear-scan register allocator, and hazard/sync scheduler
//! for the Adreno 825 (Gen8 / `ir3`) backend compiler.
//!
//! Zero external crates (`std` only, Rust 2021).

#![allow(dead_code)]

use std::collections::{BTreeSet, HashMap, HashSet};

use crate::cat01::nop_rpt;
use crate::{with_ss, with_sy};

/// SSA virtual register identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct VReg(pub u32);

/// Hardware latency / pipeline class for Adreno 825 (`ir3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LatencyClass {
    Alu,
    Sfu,
    Tex,
    MemLoad,
    MemStore,
    Ctrl,
    Mov,
}

/// Immediate scalar constant attached to an [`IrInstr`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Imm {
    None,
    F32(f32),
    U32(u32),
    I32(i32),
}

impl Imm {
    #[inline]
    fn key(self) -> (u8, u32) {
        match self {
            Imm::None => (0, 0),
            Imm::F32(v) => (1, v.to_bits()),
            Imm::U32(v) => (2, v),
            Imm::I32(v) => (3, v as u32),
        }
    }

    #[inline]
    fn as_f32(self) -> Option<f32> {
        match self {
            Imm::F32(v) => Some(v),
            _ => None,
        }
    }

    #[inline]
    fn as_u32(self) -> Option<u32> {
        match self {
            Imm::U32(v) => Some(v),
            Imm::I32(v) => Some(v as u32),
            _ => None,
        }
    }
}

/// Per-source numeric modifiers foldable into ALU/`cat3` instructions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct SrcMod {
    pub neg: bool,
    pub abs: bool,
}

impl SrcMod {
    #[inline]
    pub const fn none() -> Self {
        Self { neg: false, abs: false }
    }

    #[inline]
    pub const fn combine(outer: Self, inner: Self) -> Self {
        if outer.abs {
            Self { neg: outer.neg, abs: true }
        } else {
            Self {
                neg: outer.neg ^ inner.neg,
                abs: inner.abs,
            }
        }
    }
}

/// High-level SSA backend IR operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IrOp {
    Mov,
    FNeg,
    FAbs,
    FAdd,
    FSub,
    FMul,
    FDiv,
    Fma,
    IAdd,
    ISub,
    IMul,
    Shl,
    Shr,
    And,
    Or,
    Xor,
    Rcp,
    Rsq,
    Sqrt,
    Sin,
    Cos,
    LoadUbo,
    LoadPushConst,
    LoadGlobal,
    TexSample,
    StoreGlobal,
    Atomic,
    Output,
    Branch,
    Kill,
    End,
    Nop,
}

impl IrOp {
    #[inline]
    pub const fn latency_class(self) -> LatencyClass {
        match self {
            IrOp::Mov => LatencyClass::Mov,
            IrOp::FNeg
            | IrOp::FAbs
            | IrOp::FAdd
            | IrOp::FSub
            | IrOp::FMul
            | IrOp::FDiv
            | IrOp::Fma
            | IrOp::IAdd
            | IrOp::ISub
            | IrOp::IMul
            | IrOp::Shl
            | IrOp::Shr
            | IrOp::And
            | IrOp::Or
            | IrOp::Xor => LatencyClass::Alu,
            IrOp::Rcp | IrOp::Rsq | IrOp::Sqrt | IrOp::Sin | IrOp::Cos => LatencyClass::Sfu,
            IrOp::TexSample => LatencyClass::Tex,
            IrOp::LoadUbo | IrOp::LoadPushConst | IrOp::LoadGlobal => LatencyClass::MemLoad,
            IrOp::StoreGlobal | IrOp::Atomic => LatencyClass::MemStore,
            IrOp::Output | IrOp::Branch | IrOp::Kill | IrOp::End | IrOp::Nop => LatencyClass::Ctrl,
        }
    }

    #[inline]
    pub const fn has_side_effects(self) -> bool {
        matches!(
            self,
            IrOp::StoreGlobal | IrOp::Atomic | IrOp::Output | IrOp::Branch | IrOp::Kill | IrOp::End
        )
    }

    #[inline]
    pub const fn is_pure_alu_or_sfu(self) -> bool {
        matches!(self.latency_class(), LatencyClass::Alu | LatencyClass::Sfu)
    }

    #[inline]
    pub const fn is_commutative(self) -> bool {
        matches!(
            self,
            IrOp::FAdd | IrOp::FMul | IrOp::IAdd | IrOp::IMul | IrOp::And | IrOp::Or | IrOp::Xor
        )
    }
}

/// Single SSA IR instruction with Adreno 825 metadata.
#[derive(Debug, Clone)]
pub struct IrInstr {
    pub op: IrOp,
    pub class: LatencyClass,
    pub is_uniform: bool,
    pub is_half_precision: bool,
    pub dst: Option<VReg>,
    pub srcs: Vec<VReg>,
    pub src_mods: Vec<SrcMod>,
    pub imm: Imm,
}

impl IrInstr {
    pub fn new(op: IrOp, dst: Option<VReg>, srcs: Vec<VReg>, imm: Imm) -> Self {
        let src_mods = vec![SrcMod::none(); srcs.len()];
        Self {
            op,
            class: op.latency_class(),
            is_uniform: false,
            is_half_precision: false,
            dst,
            srcs,
            src_mods,
            imm,
        }
    }

    pub fn with_uniform(mut self, is_uniform: bool) -> Self {
        self.is_uniform = is_uniform;
        self
    }

    pub fn with_half(mut self, is_half: bool) -> Self {
        self.is_half_precision = is_half;
        self
    }

    pub fn with_mods(mut self, mods: Vec<SrcMod>) -> Self {
        self.src_mods = mods;
        self
    }

    #[inline]
    fn mod_of(&self, idx: usize) -> SrcMod {
        self.src_mods.get(idx).copied().unwrap_or_else(SrcMod::none)
    }

    #[inline]
    fn set_mod(&mut self, idx: usize, m: SrcMod) {
        if self.src_mods.len() < self.srcs.len() {
            self.src_mods.resize(self.srcs.len(), SrcMod::none());
        }
        if idx < self.src_mods.len() {
            self.src_mods[idx] = m;
        }
    }
}

/// Basic block in the backend SSA CFG.
#[derive(Debug, Clone)]
pub struct IrBlock {
    pub id: u32,
    pub instrs: Vec<IrInstr>,
    pub succs: Vec<u32>,
}

/// Scalar preamble operation hoisted for Adreno 825 `shps`..`shpe` execution.
#[derive(Debug, Clone)]
pub struct PreambleOp {
    pub dst: VReg,
    pub instr: IrInstr,
}

/// Whole shader program in SSA backend IR form.
#[derive(Debug, Clone, Default)]
pub struct IrProgram {
    pub blocks: Vec<IrBlock>,
    pub preamble: Vec<PreambleOp>,
    pub precolored: HashMap<VReg, u8>,
    pub next_vreg: u32,
}

impl IrProgram {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn fresh_vreg(&mut self) -> VReg {
        let v = VReg(self.next_vreg);
        self.next_vreg += 1;
        v
    }
}

/// Summary of optimization pass effects.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OptStats {
    pub folded: usize,
    pub fma_fused: usize,
    pub copies_propagated: usize,
    pub cse_eliminated: usize,
    pub dce_removed: usize,
    pub preamble_hoisted: usize,
}

/// Run the full optimization pipeline in canonical order.
pub fn optimize(prog: &mut IrProgram) -> OptStats {
    let mut stats = OptStats::default();
    stats.folded += pass_constant_fold(prog);
    stats.copies_propagated += pass_copy_propagation(prog);
    stats.fma_fused += pass_fma_fusion(prog);
    stats.cse_eliminated += pass_cse(prog);
    stats.copies_propagated += pass_copy_propagation(prog);
    stats.preamble_hoisted += pass_uniform_preamble_hoist(prog);
    stats.dce_removed += pass_dce(prog);
    stats
}

fn collect_const_defs(prog: &IrProgram) -> HashMap<VReg, Imm> {
    let mut map = HashMap::new();
    for p in &prog.preamble {
        if p.instr.op == IrOp::Mov && p.instr.srcs.is_empty() && p.instr.imm != Imm::None {
            map.insert(p.dst, p.instr.imm);
        }
    }
    for b in &prog.blocks {
        for ins in &b.instrs {
            if let Some(dst) = ins.dst {
                if ins.op == IrOp::Mov && ins.srcs.is_empty() && ins.imm != Imm::None {
                    map.insert(dst, ins.imm);
                }
            }
        }
    }
    map
}

/// Pass 1: Constant folding & algebraic identities (`x+0`, `x*1`, `x*0`, etc.).
pub fn pass_constant_fold(prog: &mut IrProgram) -> usize {
    let mut consts = collect_const_defs(prog);
    let mut changed = 0;

    for b in &mut prog.blocks {
        for ins in &mut b.instrs {
            let dst = match ins.dst {
                Some(d) => d,
                None => continue,
            };

            let folded: Option<IrInstr> = match ins.op {
                IrOp::FNeg => ins
                    .srcs
                    .first()
                    .and_then(|s| consts.get(s).copied())
                    .and_then(Imm::as_f32)
                    .map(|v| IrInstr::new(IrOp::Mov, Some(dst), vec![], Imm::F32(-v))),
                IrOp::FAbs => ins
                    .srcs
                    .first()
                    .and_then(|s| consts.get(s).copied())
                    .and_then(Imm::as_f32)
                    .map(|v| IrInstr::new(IrOp::Mov, Some(dst), vec![], Imm::F32(v.abs()))),
                IrOp::FAdd | IrOp::FSub | IrOp::FMul | IrOp::FDiv => {
                    let a = ins.srcs.first().copied();
                    let c_a = a.and_then(|s| consts.get(&s).copied()).and_then(Imm::as_f32);
                    let b_reg = ins.srcs.get(1).copied();
                    let c_b = b_reg
                        .and_then(|s| consts.get(&s).copied())
                        .and_then(Imm::as_f32)
                        .or_else(|| ins.imm.as_f32());

                    match (ins.op, c_a, c_b) {
                        (IrOp::FAdd, Some(x), Some(y)) => {
                            Some(IrInstr::new(IrOp::Mov, Some(dst), vec![], Imm::F32(x + y)))
                        }
                        (IrOp::FSub, Some(x), Some(y)) => {
                            Some(IrInstr::new(IrOp::Mov, Some(dst), vec![], Imm::F32(x - y)))
                        }
                        (IrOp::FMul, Some(x), Some(y)) => {
                            Some(IrInstr::new(IrOp::Mov, Some(dst), vec![], Imm::F32(x * y)))
                        }
                        (IrOp::FDiv, Some(x), Some(y)) if y != 0.0 => {
                            Some(IrInstr::new(IrOp::Mov, Some(dst), vec![], Imm::F32(x / y)))
                        }
                        (IrOp::FAdd, _, Some(0.0)) | (IrOp::FSub, _, Some(0.0)) => {
                            a.map(|r| IrInstr::new(IrOp::Mov, Some(dst), vec![r], Imm::None))
                        }
                        (IrOp::FAdd, Some(0.0), _) => {
                            b_reg.map(|r| IrInstr::new(IrOp::Mov, Some(dst), vec![r], Imm::None))
                        }
                        (IrOp::FMul, _, Some(1.0)) | (IrOp::FDiv, _, Some(1.0)) => {
                            a.map(|r| IrInstr::new(IrOp::Mov, Some(dst), vec![r], Imm::None))
                        }
                        (IrOp::FMul, Some(1.0), _) => {
                            b_reg.map(|r| IrInstr::new(IrOp::Mov, Some(dst), vec![r], Imm::None))
                        }
                        (IrOp::FMul, _, Some(0.0)) | (IrOp::FMul, Some(0.0), _) => {
                            Some(IrInstr::new(IrOp::Mov, Some(dst), vec![], Imm::F32(0.0)))
                        }
                        _ => None,
                    }
                }
                IrOp::IAdd
                | IrOp::ISub
                | IrOp::IMul
                | IrOp::Shl
                | IrOp::Shr
                | IrOp::And
                | IrOp::Or
                | IrOp::Xor => {
                    let a = ins.srcs.first().copied();
                    let c_a = a.and_then(|s| consts.get(&s).copied()).and_then(Imm::as_u32);
                    let b_reg = ins.srcs.get(1).copied();
                    let c_b = b_reg
                        .and_then(|s| consts.get(&s).copied())
                        .and_then(Imm::as_u32)
                        .or_else(|| ins.imm.as_u32());

                    match (ins.op, c_a, c_b) {
                        (IrOp::IAdd, Some(x), Some(y)) => Some(IrInstr::new(
                            IrOp::Mov,
                            Some(dst),
                            vec![],
                            Imm::U32(x.wrapping_add(y)),
                        )),
                        (IrOp::ISub, Some(x), Some(y)) => Some(IrInstr::new(
                            IrOp::Mov,
                            Some(dst),
                            vec![],
                            Imm::U32(x.wrapping_sub(y)),
                        )),
                        (IrOp::IMul, Some(x), Some(y)) => Some(IrInstr::new(
                            IrOp::Mov,
                            Some(dst),
                            vec![],
                            Imm::U32(x.wrapping_mul(y)),
                        )),
                        (IrOp::Shl, Some(x), Some(y)) => Some(IrInstr::new(
                            IrOp::Mov,
                            Some(dst),
                            vec![],
                            Imm::U32(x.wrapping_shl(y)),
                        )),
                        (IrOp::Shr, Some(x), Some(y)) => Some(IrInstr::new(
                            IrOp::Mov,
                            Some(dst),
                            vec![],
                            Imm::U32(x.wrapping_shr(y)),
                        )),
                        (IrOp::And, Some(x), Some(y)) => {
                            Some(IrInstr::new(IrOp::Mov, Some(dst), vec![], Imm::U32(x & y)))
                        }
                        (IrOp::Or, Some(x), Some(y)) => {
                            Some(IrInstr::new(IrOp::Mov, Some(dst), vec![], Imm::U32(x | y)))
                        }
                        (IrOp::Xor, Some(x), Some(y)) => {
                            Some(IrInstr::new(IrOp::Mov, Some(dst), vec![], Imm::U32(x ^ y)))
                        }
                        (IrOp::IAdd, _, Some(0))
                        | (IrOp::ISub, _, Some(0))
                        | (IrOp::Or, _, Some(0))
                        | (IrOp::Xor, _, Some(0))
                        | (IrOp::Shl, _, Some(0))
                        | (IrOp::Shr, _, Some(0))
                        | (IrOp::IMul, _, Some(1))
                        | (IrOp::And, _, Some(u32::MAX)) => {
                            a.map(|r| IrInstr::new(IrOp::Mov, Some(dst), vec![r], Imm::None))
                        }
                        (IrOp::IAdd, Some(0), _)
                        | (IrOp::Or, Some(0), _)
                        | (IrOp::Xor, Some(0), _)
                        | (IrOp::IMul, Some(1), _)
                        | (IrOp::And, Some(u32::MAX), _) => {
                            b_reg.map(|r| IrInstr::new(IrOp::Mov, Some(dst), vec![r], Imm::None))
                        }
                        (IrOp::IMul, _, Some(0))
                        | (IrOp::IMul, Some(0), _)
                        | (IrOp::And, _, Some(0))
                        | (IrOp::And, Some(0), _) => {
                            Some(IrInstr::new(IrOp::Mov, Some(dst), vec![], Imm::U32(0)))
                        }
                        _ => None,
                    }
                }
                _ => None,
            };

            if let Some(mut new_ins) = folded {
                new_ins.is_uniform = ins.is_uniform;
                new_ins.is_half_precision = ins.is_half_precision;
                if new_ins.srcs.is_empty() && new_ins.imm != Imm::None {
                    consts.insert(dst, new_ins.imm);
                }
                *ins = new_ins;
                changed += 1;
            }
        }
    }

    changed
}

fn count_uses(prog: &IrProgram) -> HashMap<VReg, usize> {
    let mut uses = HashMap::new();
    for b in &prog.blocks {
        for ins in &b.instrs {
            for s in &ins.srcs {
                *uses.entry(*s).or_insert(0) += 1;
            }
        }
    }
    uses
}

/// Pass 2: Fuse single-use `FMul(a, b)` + `FAdd/FSub` into `Fma(a, b, c)`
/// and fold `FNeg`/`FAbs` into source modifiers on ALU/`cat3` instructions.
pub fn pass_fma_fusion(prog: &mut IrProgram) -> usize {
    let mut total_fused = 0;

    let mut mod_defs: HashMap<VReg, (VReg, SrcMod)> = HashMap::new();
    for b in &prog.blocks {
        for ins in &b.instrs {
            if let Some(dst) = ins.dst {
                if ins.srcs.len() == 1 {
                    match ins.op {
                        IrOp::FNeg => {
                            mod_defs.insert(dst, (ins.srcs[0], SrcMod { neg: true, abs: false }));
                        }
                        IrOp::FAbs => {
                            mod_defs.insert(dst, (ins.srcs[0], SrcMod { neg: false, abs: true }));
                        }
                        _ => {}
                    }
                }
            }
        }
    }

    for b in &mut prog.blocks {
        for ins in &mut b.instrs {
            if !matches!(
                ins.op,
                IrOp::FAdd | IrOp::FSub | IrOp::FMul | IrOp::FDiv | IrOp::Fma | IrOp::FNeg | IrOp::FAbs
            ) {
                continue;
            }
            for i in 0..ins.srcs.len() {
                if let Some(&(base, m)) = mod_defs.get(&ins.srcs[i]) {
                    let combined = SrcMod::combine(ins.mod_of(i), m);
                    ins.srcs[i] = base;
                    ins.set_mod(i, combined);
                    total_fused += 1;
                }
            }
        }
    }

    let uses = count_uses(prog);
    let mut mul_defs: HashMap<VReg, (VReg, VReg, SrcMod, SrcMod)> = HashMap::new();
    for b in &prog.blocks {
        for ins in &b.instrs {
            if ins.op == IrOp::FMul && ins.srcs.len() == 2 {
                if let Some(dst) = ins.dst {
                    if uses.get(&dst).copied().unwrap_or(0) == 1 {
                        mul_defs.insert(
                            dst,
                            (ins.srcs[0], ins.srcs[1], ins.mod_of(0), ins.mod_of(1)),
                        );
                    }
                }
            }
        }
    }

    for b in &mut prog.blocks {
        for ins in &mut b.instrs {
            if !matches!(ins.op, IrOp::FAdd | IrOp::FSub) || ins.srcs.len() != 2 {
                continue;
            }
            let s0 = ins.srcs[0];
            let s1 = ins.srcs[1];
            let m0 = ins.mod_of(0);
            let m1 = ins.mod_of(1);

            let fused = if let Some(&(a, b_reg, ma, mb)) = mul_defs.get(&s0) {
                let c_mod = if ins.op == IrOp::FSub {
                    SrcMod::combine(SrcMod { neg: true, abs: false }, m1)
                } else {
                    m1
                };
                let a_mod = SrcMod::combine(m0, ma);
                Some((a, b_reg, s1, vec![a_mod, mb, c_mod]))
            } else if let Some(&(a, b_reg, ma, mb)) = mul_defs.get(&s1) {
                let neg_mul = if ins.op == IrOp::FSub {
                    SrcMod::combine(SrcMod { neg: true, abs: false }, m1)
                } else {
                    m1
                };
                let a_mod = SrcMod::combine(neg_mul, ma);
                Some((a, b_reg, s0, vec![a_mod, mb, m0]))
            } else {
                None
            };

            if let Some((a, b_reg, c, mods)) = fused {
                ins.op = IrOp::Fma;
                ins.class = LatencyClass::Alu;
                ins.srcs = vec![a, b_reg, c];
                ins.src_mods = mods;
                total_fused += 1;
            }
        }
    }

    total_fused
}

/// Pass 3: Eliminate redundant `Mov(dst, src)` copy chains.
pub fn pass_copy_propagation(prog: &mut IrProgram) -> usize {
    let mut copies: HashMap<VReg, VReg> = HashMap::new();
    for b in &prog.blocks {
        for ins in &b.instrs {
            if ins.op == IrOp::Mov && ins.srcs.len() == 1 && ins.imm == Imm::None {
                if let Some(dst) = ins.dst {
                    copies.insert(dst, ins.srcs[0]);
                }
            }
        }
    }

    let resolve = |mut v: VReg| -> VReg {
        let mut guard = 0;
        while let Some(&next) = copies.get(&v) {
            if next == v || guard > 64 {
                break;
            }
            v = next;
            guard += 1;
        }
        v
    };

    let mut replaced = 0;
    for b in &mut prog.blocks {
        for ins in &mut b.instrs {
            for s in &mut ins.srcs {
                let r = resolve(*s);
                if r != *s {
                    *s = r;
                    replaced += 1;
                }
            }
        }
    }
    replaced
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct CseKey {
    op: IrOp,
    is_half: bool,
    srcs: Vec<(VReg, SrcMod)>,
    imm: (u8, u32),
}

/// Pass 4: Local Common Subexpression Elimination within basic blocks for pure ALU/SFU ops.
pub fn pass_cse(prog: &mut IrProgram) -> usize {
    let mut eliminated = 0;
    for b in &mut prog.blocks {
        let mut table: HashMap<CseKey, VReg> = HashMap::new();
        for ins in &mut b.instrs {
            if !ins.op.is_pure_alu_or_sfu() {
                continue;
            }
            let dst = match ins.dst {
                Some(d) => d,
                None => continue,
            };
            let mut srcs: Vec<(VReg, SrcMod)> = ins
                .srcs
                .iter()
                .enumerate()
                .map(|(i, &r)| (r, ins.mod_of(i)))
                .collect();
            if ins.op.is_commutative() && srcs.len() == 2 && srcs[1].0 < srcs[0].0 {
                srcs.swap(0, 1);
            }
            let key = CseKey {
                op: ins.op,
                is_half: ins.is_half_precision,
                srcs,
                imm: ins.imm.key(),
            };
            if let Some(&prev_dst) = table.get(&key) {
                *ins = IrInstr::new(IrOp::Mov, Some(dst), vec![prev_dst], Imm::None)
                    .with_uniform(ins.is_uniform)
                    .with_half(ins.is_half_precision);
                eliminated += 1;
            } else {
                table.insert(key, dst);
            }
        }
    }
    eliminated
}

/// Pass 5: Dead Code Elimination preserving side-effecting ops.
pub fn pass_dce(prog: &mut IrProgram) -> usize {
    let mut live: HashSet<VReg> = HashSet::new();
    let mut changed = true;

    while changed {
        changed = false;
        for b in prog.blocks.iter().rev() {
            for ins in b.instrs.iter().rev() {
                let is_root = ins.op.has_side_effects();
                let dst_live = ins.dst.map(|d| live.contains(&d)).unwrap_or(false);
                if is_root || dst_live {
                    for &s in &ins.srcs {
                        if live.insert(s) {
                            changed = true;
                        }
                    }
                }
            }
        }
    }

    let mut removed = 0;
    for b in &mut prog.blocks {
        let before = b.instrs.len();
        b.instrs.retain(|ins| {
            ins.op.has_side_effects() || ins.dst.map(|d| live.contains(&d)).unwrap_or(false)
        });
        removed += before - b.instrs.len();
    }
    removed
}

/// Pass 6: Hoist invariant uniform UBO/push-constant loads & uniform math into `prog.preamble`
/// for Adreno 825 `shps`..`shpe` scalar preamble execution.
pub fn pass_uniform_preamble_hoist(prog: &mut IrProgram) -> usize {
    let mut uniform_defs: HashSet<VReg> = prog.preamble.iter().map(|p| p.dst).collect();
    let mut hoisted = 0;

    for b in &mut prog.blocks {
        let mut kept = Vec::with_capacity(b.instrs.len());
        for ins in b.instrs.drain(..) {
            let can_hoist = if let Some(dst) = ins.dst {
                if ins.op.has_side_effects() || prog.precolored.contains_key(&dst) {
                    false
                } else {
                    match ins.op {
                        IrOp::LoadUbo | IrOp::LoadPushConst => {
                            ins.is_uniform && ins.srcs.iter().all(|s| uniform_defs.contains(s))
                        }
                        op if op.is_pure_alu_or_sfu() => {
                            ins.is_uniform && ins.srcs.iter().all(|s| uniform_defs.contains(s))
                        }
                        _ => false,
                    }
                }
            } else {
                false
            };

            if can_hoist {
                let dst = ins.dst.unwrap();
                uniform_defs.insert(dst);
                prog.preamble.push(PreambleOp { dst, instr: ins });
                hoisted += 1;
            } else {
                kept.push(ins);
            }
        }
        b.instrs = kept;
    }

    hoisted
}

// ============================================================================
// Linear-Scan Register Allocator (`r0..r47` full = 192 scalars, `hr0..hr47` half)
// ============================================================================

/// Result of linear-scan physical register allocation.
#[derive(Debug, Clone)]
pub struct RegAllocResult {
    pub vreg_to_phys: HashMap<VReg, u8>,
    pub max_full_vec4: u32,
    pub max_half_vec4: u32,
    pub spilled: Vec<VReg>,
}

const MAX_FULL_SCALARS: u8 = 192; // r0.x .. r47.w
const MAX_HALF_SCALARS: u8 = 192; // hr0.x .. hr47.w

/// Allocate physical scalar GPRs (`0..192`) for all virtual registers in `prog`,
/// extending live ranges across loop back-edges, respecting pre-colored ABI regs,
/// and coalescing move-related registers when non-interfering.
pub fn allocate_registers(prog: &IrProgram) -> RegAllocResult {
    let mut block_start: HashMap<u32, usize> = HashMap::new();
    let mut block_end: HashMap<u32, usize> = HashMap::new();
    let mut intervals: HashMap<VReg, (usize, usize, bool)> = HashMap::new();
    let mut move_hints: HashMap<VReg, VReg> = HashMap::new();

    let mut pos = 0usize;
    for p in &prog.preamble {
        intervals.insert(p.dst, (pos, pos, p.instr.is_half_precision));
        pos += 1;
    }
    for b in &prog.blocks {
        block_start.insert(b.id, pos);
        for ins in &b.instrs {
            if let Some(dst) = ins.dst {
                intervals
                    .entry(dst)
                    .and_modify(|iv| iv.1 = iv.1.max(pos))
                    .or_insert((pos, pos, ins.is_half_precision));
                if ins.op == IrOp::Mov && ins.srcs.len() == 1 && ins.imm == Imm::None {
                    move_hints.insert(dst, ins.srcs[0]);
                }
            }
            for &s in &ins.srcs {
                intervals
                    .entry(s)
                    .and_modify(|iv| iv.1 = iv.1.max(pos))
                    .or_insert((pos, pos, ins.is_half_precision));
            }
            pos += 1;
        }
        block_end.insert(b.id, pos.saturating_sub(1));
    }

    // Extend live intervals across loop back-edges (`succ_id <= b.id`).
    for b in &prog.blocks {
        let latch_end = block_end.get(&b.id).copied().unwrap_or(0);
        for &succ in &b.succs {
            if succ <= b.id {
                if let Some(&hdr_start) = block_start.get(&succ) {
                    for iv in intervals.values_mut() {
                        if iv.0 <= hdr_start && iv.1 >= hdr_start && iv.1 < latch_end {
                            iv.1 = latch_end;
                        }
                    }
                }
            }
        }
    }

    // Pre-colored ABI registers first.
    let mut vreg_to_phys: HashMap<VReg, u8> = prog.precolored.clone();
    let mut reserved_full: HashSet<u8> = HashSet::new();
    let mut reserved_half: HashSet<u8> = HashSet::new();
    for (&v, &phys) in &prog.precolored {
        let is_half = intervals.get(&v).map(|x| x.2).unwrap_or(false);
        if is_half {
            reserved_half.insert(phys);
        } else {
            reserved_full.insert(phys);
        }
    }

    let mut ordered: Vec<(VReg, usize, usize, bool)> = intervals
        .into_iter()
        .filter(|(v, _)| !prog.precolored.contains_key(v))
        .map(|(v, (s, e, h))| (v, s, e, h))
        .collect();
    ordered.sort_by_key(|&(_, s, e, _)| (s, e));

    let mut free_full: BTreeSet<u8> = (0..MAX_FULL_SCALARS)
        .filter(|r| !reserved_full.contains(r))
        .collect();
    let mut free_half: BTreeSet<u8> = (0..MAX_HALF_SCALARS)
        .filter(|r| !reserved_half.contains(r))
        .collect();

    let mut active_full: Vec<(usize, u8)> = Vec::new();
    let mut active_half: Vec<(usize, u8)> = Vec::new();
    let mut spilled: Vec<VReg> = Vec::new();

    for (v, start, end, is_half) in ordered {
        let (active, free) = if is_half {
            (&mut active_half, &mut free_half)
        } else {
            (&mut active_full, &mut free_full)
        };

        // Expire intervals ending strictly before `start`.
        let mut i = 0;
        while i < active.len() {
            if active[i].0 < start {
                let (_, phys) = active.swap_remove(i);
                free.insert(phys);
            } else {
                i += 1;
            }
        }

        // Coalesce move-hint register if it is already free.
        let hint_phys = move_hints
            .get(&v)
            .and_then(|src| vreg_to_phys.get(src).copied())
            .filter(|p| free.contains(p));

        let chosen = if let Some(p) = hint_phys {
            free.remove(&p);
            Some(p)
        } else {
            free.pop_first()
        };

        if let Some(phys) = chosen {
            vreg_to_phys.insert(v, phys);
            active.push((end, phys));
        } else {
            spilled.push(v);
        }
    }

    let mut max_full_reg: Option<u8> = None;
    let mut max_half_reg: Option<u8> = None;
    for (v, &phys) in &vreg_to_phys {
        let is_half = prog
            .blocks
            .iter()
            .flat_map(|b| b.instrs.iter())
            .find(|ins| ins.dst == Some(*v))
            .map(|ins| ins.is_half_precision)
            .unwrap_or(false);
        if is_half {
            max_half_reg = Some(max_half_reg.map_or(phys, |m| m.max(phys)));
        } else {
            max_full_reg = Some(max_full_reg.map_or(phys, |m| m.max(phys)));
        }
    }

    let max_full_vec4 = max_full_reg.map(|r| (r as u32) / 4 + 1).unwrap_or(0);
    let max_half_vec4 = max_half_reg.map(|r| (r as u32) / 4 + 1).unwrap_or(0);

    RegAllocResult {
        vreg_to_phys,
        max_full_vec4,
        max_half_vec4,
        spilled,
    }
}

// ============================================================================
// Adreno 825 Hazard & Sync Scheduler
// ============================================================================

/// Encoded instruction annotated with physical register reads/writes for scheduling.
#[derive(Debug, Clone)]
pub struct ScheduledInstr {
    pub word: u64,
    pub dst_regs: Vec<u8>,
    pub src_regs: Vec<u8>,
    pub class: LatencyClass,
    pub is_branch: bool,
}

/// Insert minimal `(sy)` / `(ss)` sync flags and `nop_rpt` delay slots for Adreno 825:
/// - `ALU -> ALU`: 3 cycles (or 1 cycle when read only as `cat3` `src2`)
/// - `SFU -> consumer`: attach `(ss)` on the FIRST consumer
/// - `TEX/MemLoad -> consumer`: attach `(sy)` on the FIRST consumer
pub fn schedule_and_insert_syncs(stream: &[ScheduledInstr]) -> Vec<u64> {
    let mut out: Vec<u64> = Vec::with_capacity(stream.len() + 8);
    let mut alu_ready_at: HashMap<u8, usize> = HashMap::new();
    let mut pending_ss: HashSet<u8> = HashSet::new();
    let mut pending_sy: HashSet<u8> = HashSet::new();
    let mut cycle: usize = 0;

    for ins in stream {
        let mut need_sy = false;
        let mut need_ss = false;
        let mut stall: usize = 0;

        let is_cat3 = (ins.word >> 61) == 3;
        let cat3_src2 = ((ins.word >> 47) & 0xff) as u8;

        for &r in &ins.src_regs {
            if pending_sy.contains(&r) {
                need_sy = true;
            }
            if pending_ss.contains(&r) {
                need_ss = true;
            }
            if let Some(&ready) = alu_ready_at.get(&r) {
                let effective_ready = if is_cat3 && r == cat3_src2 {
                    ready.saturating_sub(2)
                } else {
                    ready
                };
                if effective_ready > cycle {
                    stall = stall.max(effective_ready - cycle);
                }
            }
        }

        // Flush pending syncs before shader `end` / control transfer if needed.
        if ins.class == LatencyClass::Ctrl && ins.word == crate::end() {
            if !pending_sy.is_empty() {
                need_sy = true;
            }
            if !pending_ss.is_empty() {
                need_ss = true;
            }
        }

        if stall > 0 {
            let mut rem = stall;
            while rem > 0 {
                let chunk = rem.min(8);
                out.push(nop_rpt((chunk - 1) as u8));
                cycle += chunk;
                rem -= chunk;
            }
        }

        let mut word = ins.word;
        if need_sy {
            word = with_sy(word);
            pending_sy.clear();
        }
        if need_ss {
            word = with_ss(word);
            pending_ss.clear();
        }

        out.push(word);
        cycle += 1;

        for &d in &ins.dst_regs {
            match ins.class {
                LatencyClass::Alu | LatencyClass::Mov => {
                    alu_ready_at.insert(d, cycle + 3);
                    pending_ss.remove(&d);
                    pending_sy.remove(&d);
                }
                LatencyClass::Sfu => {
                    pending_ss.insert(d);
                    alu_ready_at.remove(&d);
                }
                LatencyClass::Tex | LatencyClass::MemLoad => {
                    pending_sy.insert(d);
                    alu_ready_at.remove(&d);
                }
                _ => {}
            }
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{cat2, end, ldg_u32, mov_u32_imm, Cat2Op, MultiSrc, BIT_SS, BIT_SY};

    #[test]
    fn test_constant_fold_fma_cse_dce() {
        let mut p = IrProgram::new();
        let c2 = p.fresh_vreg();
        let c3 = p.fresh_vreg();
        let c5 = p.fresh_vreg();
        let a = p.fresh_vreg();
        let b = p.fresh_vreg();
        let mul = p.fresh_vreg();
        let fma = p.fresh_vreg();
        let dup1 = p.fresh_vreg();
        let dup2 = p.fresh_vreg();
        let dead = p.fresh_vreg();

        p.precolored.insert(a, 0);
        p.precolored.insert(b, 1);

        p.blocks.push(IrBlock {
            id: 0,
            succs: vec![],
            instrs: vec![
                IrInstr::new(IrOp::Mov, Some(c2), vec![], Imm::F32(2.0)),
                IrInstr::new(IrOp::Mov, Some(c3), vec![], Imm::F32(3.0)),
                IrInstr::new(IrOp::FAdd, Some(c5), vec![c2, c3], Imm::None),
                IrInstr::new(IrOp::FMul, Some(mul), vec![a, b], Imm::None),
                IrInstr::new(IrOp::FAdd, Some(fma), vec![mul, c5], Imm::None),
                IrInstr::new(IrOp::FAdd, Some(dup1), vec![a, b], Imm::None),
                IrInstr::new(IrOp::FAdd, Some(dup2), vec![b, a], Imm::None),
                IrInstr::new(IrOp::FMul, Some(dead), vec![dup1, dup2], Imm::None),
                IrInstr::new(IrOp::Output, None, vec![fma, dup2], Imm::None),
            ],
        });

        let stats = optimize(&mut p);
        assert!(stats.folded >= 1);
        assert!(stats.fma_fused >= 1);
        assert!(stats.cse_eliminated >= 1);
        assert!(stats.dce_removed >= 1);
        assert!(p.blocks[0].instrs.iter().any(|i| i.op == IrOp::Fma));
        assert!(!p.blocks[0].instrs.iter().any(|i| i.dst == Some(dead)));
    }

    #[test]
    fn test_register_reuse_20_sequential_temps() {
        let mut p = IrProgram::new();
        let mut prev = p.fresh_vreg();
        let mut instrs = vec![IrInstr::new(IrOp::Mov, Some(prev), vec![], Imm::F32(1.0))];
        for _ in 0..20 {
            let next = p.fresh_vreg();
            instrs.push(IrInstr::new(IrOp::FAdd, Some(next), vec![prev], Imm::F32(1.0)));
            prev = next;
        }
        instrs.push(IrInstr::new(IrOp::Output, None, vec![prev], Imm::None));
        p.blocks.push(IrBlock { id: 0, succs: vec![], instrs });

        let ra = allocate_registers(&p);
        assert!(ra.spilled.is_empty());
        assert!(ra.max_full_vec4 <= 1, "expected <= 4 scalar regs, got {} vec4s", ra.max_full_vec4);
    }

    #[test]
    fn test_minimal_sync_and_nop_insertion() {
        let stream = vec![
            ScheduledInstr {
                word: ldg_u32(4, 0, 0, 1),
                dst_regs: vec![4],
                src_regs: vec![0],
                class: LatencyClass::MemLoad,
                is_branch: false,
            },
            ScheduledInstr {
                word: mov_u32_imm(8, 42),
                dst_regs: vec![8],
                src_regs: vec![],
                class: LatencyClass::Mov,
                is_branch: false,
            },
            ScheduledInstr {
                word: cat2(Cat2Op::AddU, 12, MultiSrc::Gpr(4), MultiSrc::Gpr(8)),
                dst_regs: vec![12],
                src_regs: vec![4, 8],
                class: LatencyClass::Alu,
                is_branch: false,
            },
            ScheduledInstr {
                word: end(),
                dst_regs: vec![],
                src_regs: vec![],
                class: LatencyClass::Ctrl,
                is_branch: false,
            },
        ];

        let scheduled = schedule_and_insert_syncs(&stream);
        // mov_u32_imm(8, 42) must NOT get (sy) because it does not read r4!
        assert_eq!(scheduled[1] & BIT_SY, 0);
        // The consumer of r4 gets (sy) once, and no redundant (ss).
        let sy_count = scheduled.iter().filter(|&&w| (w & BIT_SY) != 0).count();
        let ss_count = scheduled.iter().filter(|&&w| (w & BIT_SS) != 0).count();
        assert_eq!(sy_count, 1);
        assert_eq!(ss_count, 0);
    }
}
