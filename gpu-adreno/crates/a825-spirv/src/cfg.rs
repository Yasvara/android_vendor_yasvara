//! SPIR-V structured control flow (`CFG`, `OpPhi` destruction, branch/switch
//! relocation, and zero-overhead function inlining) targeting Adreno 825 `ir3`.
//!
//! Harmonized directly with Mesa-verified `a825_ir3::cat01::{br, jump, kill, decode_rel_offset}`
//! (32-bit signed relative instruction offsets).

#![allow(dead_code)]

use std::collections::{BTreeMap, BTreeSet};

use a825_ir3::cat01::{br, jump, kill};
use a825_ir3::{cmps_u, mov_u32_gpr, mov_u32_imm, nop, with_ss, with_sy, CmpCond, MultiSrc};

/// A single basic block in a structured SPIR-V Control Flow Graph.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CfgBlock {
    pub label_id: u32,
    pub preds: Vec<u32>,
    pub succs: Vec<u32>,
    pub merge_block: Option<u32>,
    pub continue_block: Option<u32>,
    pub is_loop_header: bool,
}

impl CfgBlock {
    pub fn new(label_id: u32) -> Self {
        Self {
            label_id,
            preds: Vec::new(),
            succs: Vec::new(),
            merge_block: None,
            continue_block: None,
            is_loop_header: false,
        }
    }
}

/// Control Flow Graph keyed deterministically by SPIR-V block `label_id`.
#[derive(Debug, Clone, Default)]
pub struct CfgGraph {
    pub blocks: BTreeMap<u32, CfgBlock>,
    pub entry: Option<u32>,
}

impl CfgGraph {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_block(&mut self, label_id: u32) -> &mut CfgBlock {
        if self.entry.is_none() {
            self.entry = Some(label_id);
        }
        self.blocks
            .entry(label_id)
            .or_insert_with(|| CfgBlock::new(label_id))
    }

    pub fn add_edge(&mut self, from: u32, to: u32) {
        self.add_block(from);
        self.add_block(to);
        if let Some(b) = self.blocks.get_mut(&from) {
            if !b.succs.contains(&to) {
                b.succs.push(to);
            }
        }
        if let Some(b) = self.blocks.get_mut(&to) {
            if !b.preds.contains(&from) {
                b.preds.push(from);
            }
        }
    }

    pub fn set_selection_merge(&mut self, header_label: u32, merge_block: u32) {
        let block = self.add_block(header_label);
        block.merge_block = Some(merge_block);
    }

    pub fn set_loop_merge(&mut self, header_label: u32, merge_block: u32, continue_block: u32) {
        let block = self.add_block(header_label);
        block.merge_block = Some(merge_block);
        block.continue_block = Some(continue_block);
        block.is_loop_header = true;
    }

    /// Compute Reverse Post-Order (RPO) starting from `entry_label`.
    pub fn compute_rpo(&self, entry_label: u32) -> Vec<u32> {
        if !self.blocks.contains_key(&entry_label) {
            return Vec::new();
        }
        let mut visited: BTreeSet<u32> = BTreeSet::new();
        let mut postorder: Vec<u32> = Vec::with_capacity(self.blocks.len());
        let mut stack: Vec<(u32, usize)> = vec![(entry_label, 0)];
        visited.insert(entry_label);

        while let Some((node, next_idx)) = stack.last_mut() {
            let succs_len = self.blocks.get(node).map_or(0, |b| b.succs.len());
            if *next_idx < succs_len {
                let succ = self.blocks[node].succs[*next_idx];
                *next_idx += 1;
                if self.blocks.contains_key(&succ) && visited.insert(succ) {
                    stack.push((succ, 0));
                }
            } else {
                let done = *node;
                stack.pop();
                postorder.push(done);
            }
        }

        postorder.reverse();
        postorder
    }

    /// Detect all DFS back-edges `(from, to)` from `self.entry`.
    pub fn find_back_edges(&self) -> Vec<(u32, u32)> {
        let Some(entry) = self.entry else {
            return Vec::new();
        };
        self.find_back_edges_from(entry)
    }

    pub fn find_back_edges_from(&self, entry_label: u32) -> Vec<(u32, u32)> {
        if !self.blocks.contains_key(&entry_label) {
            return Vec::new();
        }
        #[derive(Clone, Copy, PartialEq, Eq)]
        enum Color {
            Gray,
            Black,
        }
        let mut color: BTreeMap<u32, Color> = BTreeMap::new();
        let mut back_edges: Vec<(u32, u32)> = Vec::new();
        let mut stack: Vec<(u32, usize)> = vec![(entry_label, 0)];
        color.insert(entry_label, Color::Gray);

        while let Some((node, next_idx)) = stack.last_mut() {
            let succs_len = self.blocks.get(node).map_or(0, |b| b.succs.len());
            if *next_idx < succs_len {
                let from = *node;
                let succ = self.blocks[&from].succs[*next_idx];
                *next_idx += 1;
                if !self.blocks.contains_key(&succ) {
                    continue;
                }
                match color.get(&succ).copied() {
                    Some(Color::Gray) => back_edges.push((from, succ)),
                    Some(Color::Black) => {}
                    None => {
                        color.insert(succ, Color::Gray);
                        stack.push((succ, 0));
                    }
                }
            } else {
                let done = *node;
                stack.pop();
                color.insert(done, Color::Black);
            }
        }

        back_edges
    }
}

/// Lowered representation of a SPIR-V `OpPhi` instruction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhiNode {
    pub dst_reg: u8,
    pub incoming: Vec<(u32, u8)>,
}

impl PhiNode {
    pub fn new(dst_reg: u8, incoming: Vec<(u32, u8)>) -> Self {
        Self { dst_reg, incoming }
    }

    pub fn src_for_pred(&self, pred_label: u32) -> Option<u8> {
        self.incoming
            .iter()
            .find(|(pred, _)| *pred == pred_label)
            .map(|(_, src)| *src)
    }
}

pub fn collect_edge_copies(phis: &[PhiNode], pred_label: u32) -> Vec<(u8, u8)> {
    phis.iter()
        .filter_map(|phi| phi.src_for_pred(pred_label).map(|src| (phi.dst_reg, src)))
        .collect()
}

/// Lower simultaneous parallel copies `[(dst, src)]` into sequential `mov_u32_gpr`,
/// safely breaking cycles with `scratch_reg`.
pub fn lower_parallel_copies(copies: &[(u8, u8)], scratch_reg: u8) -> Vec<u64> {
    let mut pending: Vec<(u8, u8)> = copies
        .iter()
        .copied()
        .filter(|(dst, src)| dst != src)
        .collect();
    let mut out: Vec<u64> = Vec::with_capacity(pending.len() + 2);

    while !pending.is_empty() {
        let ready_idx = pending
            .iter()
            .position(|(dst, _)| !pending.iter().any(|(_, other_src)| other_src == dst));

        if let Some(idx) = ready_idx {
            let (dst, src) = pending.swap_remove(idx);
            out.push(mov_u32_gpr(dst, src));
        } else {
            let (_dst, victim_src) = pending[0];
            out.push(mov_u32_gpr(scratch_reg, victim_src));
            for (_, src) in pending.iter_mut() {
                if *src == victim_src {
                    *src = scratch_reg;
                }
            }
        }
    }

    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BranchKind {
    Jump,
    Branch { pred_comp: u8, invert: bool },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PendingBranch {
    branch_pc: usize,
    target_label: u32,
    kind: BranchKind,
}

pub const DEFAULT_SWITCH_CMP_REG: u8 = 248; // p0.x
pub const DEFAULT_SWITCH_IMM_REG: u8 = 188;

/// Emits Mesa-verified `cat0` control-flow instructions and relocates all relative
/// 32-bit PC offsets in a single pass via [`patch_all_branches`].
#[derive(Debug, Clone)]
pub struct ControlFlowEmitter {
    pub code: Vec<u64>,
    pub label_pcs: BTreeMap<u32, usize>,
    pending_patches: Vec<PendingBranch>,
    switch_cmp_reg: u8,
    switch_imm_reg: u8,
}

impl Default for ControlFlowEmitter {
    fn default() -> Self {
        Self::new()
    }
}

impl ControlFlowEmitter {
    pub fn new() -> Self {
        Self {
            code: Vec::new(),
            label_pcs: BTreeMap::new(),
            pending_patches: Vec::new(),
            switch_cmp_reg: DEFAULT_SWITCH_CMP_REG,
            switch_imm_reg: DEFAULT_SWITCH_IMM_REG,
        }
    }

    pub fn set_switch_scratch(&mut self, cmp_reg: u8, imm_reg: u8) {
        self.switch_cmp_reg = cmp_reg;
        self.switch_imm_reg = imm_reg;
    }

    pub fn mark_label(&mut self, label_id: u32) {
        let pc = self.code.len();
        self.label_pcs.insert(label_id, pc);
    }

    pub fn emit_raw(&mut self, instr: u64) {
        self.code.push(instr);
    }

    pub fn emit_jump(&mut self, target_label: u32) {
        let branch_pc = self.code.len();
        self.code.push(jump(0));
        self.pending_patches.push(PendingBranch {
            branch_pc,
            target_label,
            kind: BranchKind::Jump,
        });
    }

    /// Emit `br [!]p0.<comp>, #<rel>` targeting `target_label`.
    pub fn emit_branch_cond(
        &mut self,
        pred_comp: u8,
        branch_if_nonzero: bool,
        target_label: u32,
    ) {
        let invert = !branch_if_nonzero;
        let branch_pc = self.code.len();
        self.code.push(br(pred_comp & 0x3, invert, 0));
        self.pending_patches.push(PendingBranch {
            branch_pc,
            target_label,
            kind: BranchKind::Branch {
                pred_comp: pred_comp & 0x3,
                invert,
            },
        });
    }

    pub fn emit_switch(
        &mut self,
        selector_reg: u8,
        default_label: u32,
        cases: &[(u32, u32)],
    ) {
        for &(val, target_label) in cases {
            if let Ok(imm) = i16::try_from(val) {
                if (-1024..=1023).contains(&imm) {
                    self.code.push(cmps_u(
                        CmpCond::Eq,
                        self.switch_cmp_reg,
                        MultiSrc::Gpr(selector_reg),
                        MultiSrc::Imm11(imm),
                    ));
                } else {
                    self.code.push(mov_u32_imm(self.switch_imm_reg, val));
                    self.code.push(cmps_u(
                        CmpCond::Eq,
                        self.switch_cmp_reg,
                        MultiSrc::Gpr(selector_reg),
                        MultiSrc::Gpr(self.switch_imm_reg),
                    ));
                }
            } else {
                self.code.push(mov_u32_imm(self.switch_imm_reg, val));
                self.code.push(cmps_u(
                    CmpCond::Eq,
                    self.switch_cmp_reg,
                    MultiSrc::Gpr(selector_reg),
                    MultiSrc::Gpr(self.switch_imm_reg),
                ));
            }
            self.emit_branch_cond(0, true, target_label);
        }
        self.emit_jump(default_label);
    }

    pub fn emit_kill_if(&mut self, pred_comp: u8, kill_if_nonzero: bool) {
        self.code.push(kill(pred_comp & 0x3, !kill_if_nonzero));
    }

    pub fn emit_control_barrier(&mut self) {
        self.code.push(with_sy(with_ss(nop())));
    }

    /// Patch every placeholder `cat0` `br`/`jump` with exact signed 32-bit PC offset.
    pub fn patch_all_branches(&mut self) -> Result<(), String> {
        for patch in &self.pending_patches {
            let Some(&target_pc) = self.label_pcs.get(&patch.target_label) else {
                return Err(format!(
                    "unresolved branch target label {} at pc {}",
                    patch.target_label, patch.branch_pc
                ));
            };
            let rel_i32 = (target_pc as i32) - (patch.branch_pc as i32);
            self.code[patch.branch_pc] = match patch.kind {
                BranchKind::Jump => jump(rel_i32),
                BranchKind::Branch { pred_comp, invert } => br(pred_comp, invert, rel_i32),
            };
        }
        self.pending_patches.clear();
        Ok(())
    }

    pub fn pending_count(&self) -> usize {
        self.pending_patches.len()
    }
}

/// Zero-overhead SPIR-V function inliner context.
#[derive(Debug, Clone)]
pub struct InlineContext {
    next_id: u32,
    id_map: BTreeMap<u32, u32>,
    pub continuation_label: u32,
    pub dst_reg: Option<u8>,
    pub return_incoming: Vec<(u32, u8)>,
}

impl InlineContext {
    pub fn new(next_id: u32, continuation_label: u32, dst_reg: Option<u8>) -> Self {
        Self {
            next_id,
            id_map: BTreeMap::new(),
            continuation_label,
            dst_reg,
            return_incoming: Vec::new(),
        }
    }

    pub fn bind_id(&mut self, old_id: u32, new_id: u32) {
        self.id_map.insert(old_id, new_id);
    }

    pub fn remap_id(&mut self, old_id: u32) -> u32 {
        if let Some(&mapped) = self.id_map.get(&old_id) {
            return mapped;
        }
        let fresh = self.next_id;
        self.next_id += 1;
        self.id_map.insert(old_id, fresh);
        fresh
    }

    pub fn rewrite_return_value(
        &mut self,
        ret_block_label: u32,
        value_reg: u8,
        emitter: &mut ControlFlowEmitter,
    ) {
        self.return_incoming.push((ret_block_label, value_reg));
        if let Some(dst) = self.dst_reg {
            if dst != value_reg {
                emitter.emit_raw(mov_u32_gpr(dst, value_reg));
            }
        }
        emitter.emit_jump(self.continuation_label);
    }

    pub fn into_return_phi(self) -> Option<PhiNode> {
        let dst = self.dst_reg?;
        if self.return_incoming.is_empty() {
            return None;
        }
        Some(PhiNode::new(dst, self.return_incoming))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use a825_ir3::cat01::decode_rel_offset;

    fn exec_mov_u32_gpr(instrs: &[u64], regs: &mut [u32; 256]) {
        for &ins in instrs {
            assert_eq!(ins >> 61, 1);
            let dst = ((ins >> 32) & 0xFF) as usize;
            let src = (ins & 0xFF) as usize;
            regs[dst] = regs[src];
        }
    }

    #[test]
    fn test_rpo_and_loop_back_edge() {
        let mut cfg = CfgGraph::new();
        cfg.add_edge(1, 2);
        cfg.add_edge(2, 3);
        cfg.add_edge(2, 5);
        cfg.add_edge(3, 4);
        cfg.add_edge(4, 2);
        cfg.set_loop_merge(2, 5, 4);

        let rpo = cfg.compute_rpo(1);
        assert_eq!(rpo[0], 1);
        assert_eq!(cfg.find_back_edges(), vec![(4, 2)]);
    }

    #[test]
    fn test_parallel_copy_cyclic_swap() {
        let mut regs = [0u32; 256];
        regs[2] = 0x1111_2222;
        regs[3] = 0xAAAA_BBBB;
        let seq = lower_parallel_copies(&[(2, 3), (3, 2)], 180);
        exec_mov_u32_gpr(&seq, &mut regs);
        assert_eq!(regs[2], 0xAAAA_BBBB);
        assert_eq!(regs[3], 0x1111_2222);
    }

    #[test]
    fn test_diamond_and_loop_branch_patching_mesa_cat0() {
        let mut em = ControlFlowEmitter::new();
        em.mark_label(10);
        em.emit_branch_cond(0, false, 12); // pc 0 -> +4
        em.mark_label(11);
        em.emit_raw(nop()); // pc 1
        em.emit_raw(nop()); // pc 2
        em.emit_jump(10); // pc 3 -> -3
        em.mark_label(12);
        em.emit_raw(a825_ir3::end()); // pc 4

        em.patch_all_branches().expect("patch ok");
        assert_eq!(decode_rel_offset(em.code[0]), 4);
        assert_eq!(decode_rel_offset(em.code[3]), -3);
        // Must pass Mesa-harmonized ir3 validator!
        assert!(a825_ir3::disasm::validate_program(&em.code).is_ok());
    }
}
