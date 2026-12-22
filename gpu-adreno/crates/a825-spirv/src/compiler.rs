//! Unified SPIR-V 1.0–1.6 -> Adreno 825 (`gen8_6_0`) shader compiler.
//!
//! Integrates `decoder`, `cfg`, `glsl450`, `gfx_io`, and `a825_ir3::{alu, cat01, disasm}`
//! to compile real 3D graphics (VS/FS) and control-flow compute (CS) SPIR-V shaders
//! with push constants, VFD vertex attributes, `mat4 * vec4`, `GLSL.std.450`,
//! structured control flow (`OpLoopMerge`/`OpSelectionMerge`/`OpPhi`/`OpBranchConditional`),
//! and `OpKill` / `OpDemoteToHelperInvocation`.
//!
//! Zero external crates (`std`/`core` only, Rust 2021).

use std::collections::{BTreeMap, HashMap, HashSet};

use a825_hw::{regid, REGID_UNUSED};
use a825_ir3::alu::{cat2_full, Cat2ExtOp, SrcMod, REG_P0_X};
use a825_ir3::cat01::{cov_gpr, nop_rpt, prede, predf, predt, with_jp, DataType};
use a825_ir3::disasm::validate_program;
use a825_ir3::mem_tex::{
    getsize_bindless, isaml_bindless, ldlv, sam_bindless, samb_bindless, saml_bindless, Cat5Desc, TexDim, TexType,
};
use a825_ir3::{
    bary_f, cat2, cmps_u, end, ldg_u32, mov_f32_const, mov_f32_gpr, mov_f32_imm, mov_u32_const,
    mov_u32_gpr, mov_u32_imm, nop, sel_b32, stg_u32, with_ss, with_sy, Cat2Op, Cat3Src, CmpCond,
    MultiSrc,
};

use crate::cfg::{collect_edge_copies, lower_parallel_copies, CfgGraph, ControlFlowEmitter, PhiNode};
use crate::decoder::{RawInst, SpirvBlock, ExecutionMode, ExecutionModel, SpirvConst, SpirvModule, SpirvType};
use crate::gfx::{CompiledGraphicsShader, GraphicsStage};
use crate::gfx_io::{VfdLayout, VsInputAttr};
use crate::glsl450::{
    AluLowerer, CEIL, COS, CROSS, DISTANCE, EXP, EXP2, FABS, FCLAMP, FLOOR, FMA, FMAX, FMIN, FMIX,
    FRACT, INVERSE_SQRT, LENGTH, LOG, LOG2, NORMALIZE, PACK_HALF_2X16, POW, REFLECT, SIN,
    SMOOTH_STEP, SQRT, STEP,
};
use crate::{CompiledComputeShader, CONST_PUSH_BASE_VEC4, CONST_TOTAL_VEC4, GPR_WGID};

// SPIR-V opcodes
const OP_EXT_INST: u16 = 12;
const OP_VARIABLE: u16 = 59;
const OP_LOAD: u16 = 61;
const OP_STORE: u16 = 62;
const OP_ACCESS_CHAIN: u16 = 65;
const OP_IN_BOUNDS_ACCESS_CHAIN: u16 = 66;
const OP_VECTOR_SHUFFLE: u16 = 79;
const OP_COMPOSITE_CONSTRUCT: u16 = 80;
const OP_COMPOSITE_EXTRACT: u16 = 81;
const OP_COMPOSITE_INSERT: u16 = 82;
const OP_COPY_OBJECT: u16 = 83;
const OP_CONVERT_F_TO_U: u16 = 109;
const OP_CONVERT_F_TO_S: u16 = 110;
const OP_CONVERT_S_TO_F: u16 = 111;
const OP_CONVERT_U_TO_F: u16 = 112;
const OP_BITCAST: u16 = 124;
const OP_IMAGE_READ: u16 = 98;
const OP_SNEGATE: u16 = 126;
const OP_FNEGATE: u16 = 127;
const OP_NOT: u16 = 200;
const OP_IADD: u16 = 128;
const OP_FADD: u16 = 129;
const OP_ISUB: u16 = 130;
const OP_FSUB: u16 = 131;
const OP_IMUL: u16 = 132;
const OP_FMUL: u16 = 133;
const OP_UDIV: u16 = 134;
const OP_SDIV: u16 = 135;
const OP_FDIV: u16 = 136;
const OP_UMOD: u16 = 137;
const OP_SREM: u16 = 138;
const OP_SMOD: u16 = 139;
const OP_FREM: u16 = 140;
const OP_FMOD: u16 = 141;
const OP_VECTOR_TIMES_SCALAR: u16 = 142;
const OP_MATRIX_TIMES_VECTOR: u16 = 145;
const OP_DOT: u16 = 148;
const OP_LOGICAL_NOT: u16 = 168;
const OP_SELECT: u16 = 169;
const OP_IEQUAL: u16 = 170;
const OP_INOT_EQUAL: u16 = 171;
const OP_UGREATER_THAN: u16 = 172;
const OP_SGREATER_THAN: u16 = 173;
const OP_UGREATER_THAN_EQUAL: u16 = 174;
const OP_SGREATER_THAN_EQUAL: u16 = 175;
const OP_ULESS_THAN: u16 = 176;
const OP_SLESS_THAN: u16 = 177;
const OP_ULESS_THAN_EQUAL: u16 = 178;
const OP_SLESS_THAN_EQUAL: u16 = 179;
const OP_FORD_EQUAL: u16 = 180;
const OP_FORD_NOT_EQUAL: u16 = 182;
const OP_FORD_LESS_THAN: u16 = 184;
const OP_FORD_GREATER_THAN: u16 = 186;
const OP_FORD_LESS_THAN_EQUAL: u16 = 188;
const OP_FORD_GREATER_THAN_EQUAL: u16 = 190;
const OP_SHIFT_RIGHT_LOGICAL: u16 = 194;
const OP_SHIFT_RIGHT_ARITH: u16 = 195;
const OP_SHIFT_LEFT_LOGICAL: u16 = 196;
const OP_BITWISE_OR: u16 = 197;
const OP_BITWISE_XOR: u16 = 198;
const OP_BITWISE_AND: u16 = 199;
const OP_PHI: u16 = 245;
const OP_LOOP_MERGE: u16 = 246;
const OP_SELECTION_MERGE: u16 = 247;
const OP_BRANCH: u16 = 249;
const OP_BRANCH_CONDITIONAL: u16 = 250;
const OP_KILL: u16 = 252;
const OP_RETURN: u16 = 253;
const OP_DEMOTE_TO_HELPER: u16 = 234;
const OP_SAMPLED_IMAGE: u16 = 86;
const OP_FUNCTION_CALL: u16 = 57;
const OP_IMAGE_SAMPLE_IMPLICIT_LOD: u16 = 87;
const OP_IMAGE_SAMPLE_EXPLICIT_LOD: u16 = 88;
const OP_IMAGE_SAMPLE_DREF_IMPLICIT_LOD: u16 = 90;
const OP_IMAGE_SAMPLE_DREF_EXPLICIT_LOD: u16 = 91;
const OP_IMAGE_FETCH: u16 = 95;
const OP_IMAGE_GATHER: u16 = 96;
const OP_IMAGE_QUERY_SIZE_LOD: u16 = 103;
const OP_IMAGE_QUERY_SIZE: u16 = 104;
const OP_ANY: u16 = 154;
const OP_ALL: u16 = 155;
const OP_LOGICAL_OR: u16 = 166;
const OP_LOGICAL_AND: u16 = 167;
const OP_BIT_FIELD_INSERT: u16 = 201;
const OP_BIT_FIELD_S_EXTRACT: u16 = 202;
const OP_BIT_FIELD_U_EXTRACT: u16 = 203;
const OP_DPDX: u16 = 207;
const OP_DPDY: u16 = 208;
const OP_FWIDTH: u16 = 209;
const OP_DPDX_FINE: u16 = 210;
const OP_DPDY_FINE: u16 = 211;
const OP_FWIDTH_FINE: u16 = 212;
const OP_DPDX_COARSE: u16 = 213;
const OP_DPDY_COARSE: u16 = 214;
const OP_FWIDTH_COARSE: u16 = 215;

/// Base constant dword index for Graphics UBO/SSBO 64-bit GPU VA table (`c16..c23`).
/// Each binding `b` (0..15) occupies 2 dwords: `(lo, hi)` at `c[64 + b*2]` and `c[65 + b*2]`.
pub const GFX_UBO_CONST_BASE_DWORD: u32 = 64;

// Storage classes
const SC_UNIFORM_CONSTANT: u32 = 0;
const SC_INPUT: u32 = 1;
const SC_UNIFORM: u32 = 2;
const SC_OUTPUT: u32 = 3;
const SC_WORKGROUP: u32 = 4;
const SC_PRIVATE: u32 = 6;
const SC_FUNCTION: u32 = 7;
const SC_PUSH_CONSTANT: u32 = 9;
const SC_STORAGE_BUFFER: u32 = 12;

// BuiltIns
const BUILTIN_POSITION: u32 = 0;
const BUILTIN_FRAG_COORD: u32 = 15;
const BUILTIN_FRONT_FACING: u32 = 17;
const BUILTIN_FRAG_DEPTH: u32 = 22;
const BUILTIN_WORKGROUP_SIZE: u32 = 25;
const BUILTIN_WORKGROUP_ID: u32 = 26;
const BUILTIN_LOCAL_INVOCATION_ID: u32 = 27;
const BUILTIN_GLOBAL_INVOCATION_ID: u32 = 28;
const BUILTIN_LOCAL_INVOCATION_INDEX: u32 = 29;
const BUILTIN_SUBGROUP_SIZE: u32 = 36;
const BUILTIN_SUBGROUP_MAX_SIZE: u32 = 37;
const BUILTIN_NUM_SUBGROUPS: u32 = 38;
const BUILTIN_NUM_ENQUEUED_SUBGROUPS: u32 = 39;
const BUILTIN_SUBGROUP_ID: u32 = 40;
const BUILTIN_SUBGROUP_LOCAL_INVOCATION_ID: u32 = 41;
const BUILTIN_VERTEX_INDEX: u32 = 42;
const BUILTIN_INSTANCE_INDEX: u32 = 43;

#[derive(Debug, Clone)]
enum Val {
    Scalar(u8),
    Vec(Vec<u8>),
    /// Column-major 4x4 matrix stored as 4 column vec4s of GPRs.
    Mat4([[u8; 4]; 4]),
}

impl Val {
    fn as_scalar(&self) -> Result<u8, String> {
        match self {
            Val::Scalar(r) => Ok(*r),
            Val::Vec(v) if !v.is_empty() => Ok(v[0]),
            _ => Err("expected scalar SSA value".into()),
        }
    }

    fn as_vec(&self) -> Vec<u8> {
        match self {
            Val::Scalar(r) => vec![*r],
            Val::Vec(v) => v.clone(),
            Val::Mat4(cols) => cols[0].to_vec(),
        }
    }

    fn as_vec4(&self) -> [u8; 4] {
        match self {
            Val::Scalar(r) => [*r, *r, *r, *r],
            Val::Vec(v) => {
                let mut out = [0u8; 4];
                for i in 0..4 {
                    out[i] = *v.get(i).or_else(|| v.last()).unwrap_or(&0);
                }
                out
            }
            Val::Mat4(cols) => cols[0],
        }
    }
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
enum PtrTarget {
    InVertexIndex,
    InInstanceIndex,
    InLocation { location: u32, comps: u8, comp: Option<u8>, flat: bool },
    OutPosition { comp: Option<u8> },
    OutFragDepth,
    OutLocation { location: u32, comps: u8, comp: Option<u8> },
    PushConstant { dword_offset: u32, ty_id: u32 },
    UniformBuf { set: u32, binding: u32, byte_offset: u32, ty_id: u32 },
    SampledImage { set: u32, binding: u32 },
    Ssbo { binding: u32, elem_index_reg: Option<u8> },
    BuiltIn { builtin: u32, comp: Option<u32> },
    FunctionLocal { regs: Vec<u8> },
    Private { var_id: u32, ty_id: u32, comp: Option<u32> },
    PrivateArrayElem { var_id: u32, const_idx: Option<u32>, idx_reg: u8 },
}

fn alloc_zero_val(
    ty_id: u32,
    module: &SpirvModule,
    ra: &mut RegAlloc,
    cf: &mut ControlFlowEmitter,
    need_sy: &mut bool,
) -> Result<Val, String> {
    match module.types.get(&ty_id) {
        Some(SpirvType::Matrix { cols: 4, .. }) => {
            let mut mat = [[0u8; 4]; 4];
            for col in 0..4 {
                let cregs = ra.alloc_vec4()?;
                for row in 0..4 {
                    emit_instr_sync(cf, need_sy, mov_u32_imm(cregs[row], 0));
                }
                mat[col] = cregs;
            }
            emit_alu_nops(cf);
            Ok(Val::Mat4(mat))
        }
        Some(SpirvType::Vector { count, .. }) => {
            let cnt = (*count).clamp(1, 4) as usize;
            let regs = ra.alloc_vec(cnt)?;
            for &r in &regs {
                emit_instr_sync(cf, need_sy, mov_u32_imm(r, 0));
            }
            emit_alu_nops(cf);
            Ok(Val::Vec(regs))
        }
        _ => {
            let r = ra.alloc_scalar()?;
            emit_instr_sync(cf, need_sy, mov_u32_imm(r, 0));
            emit_alu_nops(cf);
            Ok(Val::Scalar(r))
        }
    }
}

fn type_components(module: &SpirvModule, ty_id: u32) -> (u8, bool) {
    match module.types.get(&ty_id) {
        Some(SpirvType::Float { .. }) => (1, false),
        Some(SpirvType::Int { .. }) | Some(SpirvType::Bool) => (1, true),
        Some(SpirvType::Vector { elem, count }) => {
            let (_, is_int) = type_components(module, *elem);
            ((*count).clamp(1, 4) as u8, is_int)
        }
        _ => (4, false),
    }
}

fn is_float_type(module: &SpirvModule, ty_id: u32) -> bool {
    match module.types.get(&ty_id) {
        Some(SpirvType::Float { .. }) => true,
        Some(SpirvType::Vector { elem, .. }) => is_float_type(module, *elem),
        Some(SpirvType::Matrix { col_type, .. }) => is_float_type(module, *col_type),
        _ => false,
    }
}

fn resolve_const_u32(module: &SpirvModule, id: u32) -> Option<u32> {
    match module.consts.get(&id) {
        Some(SpirvConst::Scalar(v)) => Some(*v as u32),
        Some(SpirvConst::Bool(b)) => Some(if *b { 1 } else { 0 }),
        Some(SpirvConst::SpecScalar { default, .. }) => Some(*default as u32),
        Some(SpirvConst::Null(_)) => Some(0),
        _ => None,
    }
}

struct RegAlloc {
    start_reg: u8,
    max_reg_used: u8,
    limit: u8,
    /// Bitset of currently live scalar registers `0..192` (3 x 64 bits).
    used: [u64; 3],
}

impl RegAlloc {
    fn new(start_reg: u8, limit: u8) -> Self {
        let mut used = [0u64; 3];
        for r in 0..start_reg.min(192) {
            used[(r / 64) as usize] |= 1u64 << (r % 64);
        }
        Self {
            start_reg,
            max_reg_used: start_reg,
            limit: limit.min(192),
            used,
        }
    }

    #[inline]
    fn is_used(&self, r: u8) -> bool {
        let idx = (r / 64) as usize;
        idx >= 3 || (self.used[idx] & (1u64 << (r % 64))) != 0
    }

    #[inline]
    fn mark_used(&mut self, r: u8) {
        let idx = (r / 64) as usize;
        if idx < 3 {
            self.used[idx] |= 1u64 << (r % 64);
            self.max_reg_used = self.max_reg_used.max(r + 1);
        }
    }

    fn alloc_scalar(&mut self) -> Result<u8, String> {
        // First pass: pack scalars into already-partially-used 4-reg groups so intact
        // 4-wide contiguous slots stay free for `alloc_vec4_contig` (`sam`/`isaml`).
        for r in self.start_reg..self.limit {
            if !self.is_used(r) {
                let grp = r & !3;
                let any_sibling_used = (0..4u8).any(|k| {
                    let s = grp + k;
                    s != r && s < self.limit && self.is_used(s)
                });
                if any_sibling_used {
                    self.mark_used(r);
                    return Ok(r);
                }
            }
        }
        // Second pass: open a fresh group from the lowest free scalar.
        for r in self.start_reg..self.limit {
            if !self.is_used(r) {
                self.mark_used(r);
                return Ok(r);
            }
        }
        Err(format!("exceeded ir3 register file budget ({}) need=1 free={} max={}", self.limit, self.free_count(), self.max_reg_used))
    }

    fn free_reg(&mut self, r: u8) {
        if r >= self.start_reg && r < self.limit {
            let idx = (r / 64) as usize;
            if idx < 3 {
                self.used[idx] &= !(1u64 << (r % 64));
            }
        }
    }

    fn gc_unreferenced(
        &mut self,
        phi_scratch_reg: u8,
        vals: &HashMap<u32, Val>,
        private_vals: &HashMap<u32, Val>,
        ptrs: &HashMap<u32, PtrTarget>,
    ) {
        let mut live = [0u64; 3];
        let mut mark = |r: u8| {
            let idx = (r / 64) as usize;
            if idx < 3 {
                live[idx] |= 1u64 << (r % 64);
            }
        };
        for r in 0..self.start_reg.min(192) {
            mark(r);
        }
        mark(phi_scratch_reg);
        for v in vals.values().chain(private_vals.values()) {
            match v {
                Val::Scalar(r) => mark(*r),
                Val::Vec(regs) => {
                    for &r in regs {
                        mark(r);
                    }
                }
                Val::Mat4(cols) => {
                    for c in cols {
                        for &r in c {
                            mark(r);
                        }
                    }
                }
            }
        }
        for p in ptrs.values() {
            match p {
                PtrTarget::FunctionLocal { regs } => {
                    for &r in regs {
                        mark(r);
                    }
                }
                PtrTarget::Ssbo {
                    elem_index_reg: Some(er),
                    ..
                } => mark(*er),
                _ => {}
            }
        }
        self.used = live;
    }

    fn alloc_vec_contig(&mut self, count: usize) -> Result<Vec<u8>, String> {
        let count = count.clamp(1, 4);
        if count == 1 {
            return Ok(vec![self.alloc_scalar()?]);
        }
        // For vec4 (e.g. sam_bindless dst), prefer 4-aligned contiguous slots first, then any contiguous run.
        let passes: &[u8] = if count == 4 { &[4, 1] } else { &[1] };
        for &step in passes {
            let start = if step == 4 { (self.start_reg + 3) & !3 } else { self.start_reg };
            let mut base = start;
            while (base as usize) + count <= (self.limit as usize) {
                let mut ok = true;
                for i in 0..count as u8 {
                    if self.is_used(base + i) {
                        ok = false;
                        break;
                    }
                }
                if ok {
                    let mut out = Vec::with_capacity(count);
                    for i in 0..count as u8 {
                        self.mark_used(base + i);
                        out.push(base + i);
                    }
                    return Ok(out);
                }
                base = base.saturating_add(step);
            }
        }
        Err(format!("exceeded ir3 register file budget ({}) need_contig={} free={} max={}", self.limit, count, self.free_count(), self.max_reg_used))
    }

    fn alloc_vec(&mut self, count: usize) -> Result<Vec<u8>, String> {
        let count = count.clamp(1, 4);
        if let Ok(v) = self.alloc_vec_contig(count) {
            return Ok(v);
        }
        // Non-contiguous fallback for ALU / composite / shuffle / constant vectors.
        if self.free_count() < count {
            return Err(format!("exceeded ir3 register file budget ({}) need={} free={} max={}", self.limit, count, self.free_count(), self.max_reg_used));
        }
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            out.push(self.alloc_scalar()?);
        }
        Ok(out)
    }

    fn alloc_vec4_contig(&mut self) -> Result<[u8; 4], String> {
        let v = self.alloc_vec_contig(4)?;
        Ok([v[0], v[1], v[2], v[3]])
    }

    fn alloc_vec4(&mut self) -> Result<[u8; 4], String> {
        let v = self.alloc_vec(4)?;
        Ok([v[0], v[1], v[2], v[3]])
    }

    fn highest_live(&mut self) -> u8 {
        let mut h = self.start_reg;
        for r in (self.start_reg..self.limit).rev() {
            if self.is_used(r) {
                h = r + 1;
                break;
            }
        }
        let res = h.min(self.limit.saturating_sub(12));
        self.max_reg_used = self.max_reg_used.max((res + 12).min(self.limit));
        res
    }

    fn free_count(&self) -> usize {
        let mut count = 0usize;
        for r in self.start_reg..self.limit {
            if !self.is_used(r) {
                count += 1;
            }
        }
        count
    }
}

/// Compute function-wide loop-safe RPO reclamation map: `(blk_idx, inst_idx) -> Vec<ssa_id>`.
/// - Constants in `module.consts` are reclaimed at their last use in EVERY block (they can always
///   be cheaply re-materialized by `materialize_val` if needed again in a later block).
/// - Non-constant SSA defs are reclaimed at their global last use `(blk_idx, inst_idx)`,
///   extended to the end of any enclosing natural loop latch if defined before the loop header.
fn emit_private_store(
    var_id: u32,
    ty_id: u32,
    comp: Option<u32>,
    v: &Val,
    module: &SpirvModule,
    private_vals: &mut HashMap<u32, Val>,
    ra: &mut RegAlloc,
    cf: &mut ControlFlowEmitter,
    need_sy: &mut bool,
) -> Result<(), String> {
    if !private_vals.contains_key(&var_id) {
        let backing = match module.types.get(&ty_id) {
            Some(SpirvType::Matrix { cols: 4, .. }) => {
                let mut mat = [[0u8; 4]; 4];
                for col in 0..4 {
                    for row in 0..4 {
                        let r = ra.alloc_scalar()?;
                        if comp.is_some() {
                            emit_instr_sync(cf, need_sy, mov_u32_imm(r, 0));
                        }
                        mat[col][row] = r;
                    }
                }
                if comp.is_some() {
                    emit_alu_nops(cf);
                }
                Val::Mat4(mat)
            }
            Some(SpirvType::Vector { count, .. }) => {
                let n = (*count).clamp(1, 4) as usize;
                let mut regs = Vec::with_capacity(n);
                for _ in 0..n {
                    let r = ra.alloc_scalar()?;
                    if comp.is_some() {
                        emit_instr_sync(cf, need_sy, mov_u32_imm(r, 0));
                    }
                    regs.push(r);
                }
                if comp.is_some() {
                    emit_alu_nops(cf);
                }
                if n == 1 {
                    Val::Scalar(regs[0])
                } else {
                    Val::Vec(regs)
                }
            }
            _ => {
                let r = ra.alloc_scalar()?;
                Val::Scalar(r)
            }
        };
        private_vals.insert(var_id, backing);
    }

    let backing = private_vals.get(&var_id).cloned().unwrap();
    if let Some(c) = comp {
        let bregs = backing.as_vec();
        let dst_r = bregs[(c as usize).min(bregs.len() - 1)];
        let src_r = *v.as_vec().first().unwrap_or(&0);
        if dst_r != src_r {
            emit_instr_sync(cf, need_sy, mov_u32_gpr(dst_r, src_r));
            emit_alu_nops(cf);
        }
    } else {
        match (backing, v) {
            (Val::Mat4(dcols), Val::Mat4(scols)) => {
                let mut moved = false;
                for col in 0..4 {
                    for row in 0..4 {
                        if dcols[col][row] != scols[col][row] {
                            emit_instr_sync(
                                cf,
                                need_sy,
                                mov_u32_gpr(dcols[col][row], scols[col][row]),
                            );
                            moved = true;
                        }
                    }
                }
                if moved {
                    emit_alu_nops(cf);
                }
            }
            (b, src_v) => {
                let bregs = b.as_vec();
                let sv = src_v.as_vec();
                let mut moved = false;
                for (i, &dst_r) in bregs.iter().enumerate() {
                    let src_r = sv[i.min(sv.len() - 1)];
                    if dst_r != src_r {
                        emit_instr_sync(cf, need_sy, mov_u32_gpr(dst_r, src_r));
                        moved = true;
                    }
                }
                if moved {
                    emit_alu_nops(cf);
                }
            }
        }
    }
    Ok(())
}

fn emit_private_load(
    var_id: u32,
    comp: Option<u32>,
    res_ty_id: u32,
    module: &SpirvModule,
    private_vals: &HashMap<u32, Val>,
    ra: &mut RegAlloc,
    cf: &mut ControlFlowEmitter,
    need_sy: &mut bool,
) -> Result<Val, String> {
    if let Some(backing) = private_vals.get(&var_id) {
        if let Some(c) = comp {
            let bregs = backing.as_vec();
            let src_r = bregs[(c as usize).min(bregs.len() - 1)];
            let dst_r = ra.alloc_scalar()?;
            emit_instr_sync(cf, need_sy, mov_u32_gpr(dst_r, src_r));
            emit_alu_nops(cf);
            return Ok(Val::Scalar(dst_r));
        }
        match backing {
            Val::Scalar(src_r) => {
                let dst_r = ra.alloc_scalar()?;
                emit_instr_sync(cf, need_sy, mov_u32_gpr(dst_r, *src_r));
                emit_alu_nops(cf);
                Ok(Val::Scalar(dst_r))
            }
            Val::Vec(bregs) => {
                let mut dst = Vec::with_capacity(bregs.len());
                for &src_r in bregs {
                    let d = ra.alloc_scalar()?;
                    emit_instr_sync(cf, need_sy, mov_u32_gpr(d, src_r));
                    dst.push(d);
                }
                emit_alu_nops(cf);
                if dst.len() == 1 {
                    Ok(Val::Scalar(dst[0]))
                } else {
                    Ok(Val::Vec(dst))
                }
            }
            Val::Mat4(bcols) => {
                let mut dcols = [[0u8; 4]; 4];
                for col in 0..4 {
                    for row in 0..4 {
                        let d = ra.alloc_scalar()?;
                        emit_instr_sync(cf, need_sy, mov_u32_gpr(d, bcols[col][row]));
                        dcols[col][row] = d;
                    }
                }
                emit_alu_nops(cf);
                Ok(Val::Mat4(dcols))
            }
        }
    } else {
        alloc_zero_val(res_ty_id, module, ra, cf, need_sy)
    }
}

fn compute_reclaim_schedule(
    rpo: &[u32],
    block_map: &HashMap<u32, &crate::decoder::SpirvBlock>,
    raw_phis: &HashMap<u32, Vec<(u32, Vec<(u32, u32)>)>>,
    module: &SpirvModule,
    reclaim_priv: bool,
) -> HashMap<(usize, usize), Vec<u32>> {
    let mut rpo_pos: HashMap<u32, usize> = HashMap::with_capacity(rpo.len());
    for (i, &lbl) in rpo.iter().enumerate() {
        rpo_pos.insert(lbl, i);
    }

    // 1. Detect natural back-edges (u_idx -> h_idx where h_idx <= u_idx) -> loop ranges [h..=u],
    //    and OpSelectionMerge diamonds [h..=m] so values aren't freed inside sibling branch arms.
    let mut loops: Vec<(usize, usize)> = Vec::new();
    let mut selections: Vec<(usize, usize)> = Vec::new();
    for (u_idx, &lbl) in rpo.iter().enumerate() {
        let Some(block) = block_map.get(&lbl) else {
            continue;
        };
        if let Some(term) = block.insts.last() {
            let targets: &[u32] = match term.opcode {
                OP_BRANCH if !term.words.is_empty() => &term.words[0..1],
                OP_BRANCH_CONDITIONAL if term.words.len() >= 3 => &term.words[1..3],
                _ => &[],
            };
            for &t in targets {
                if let Some(&h_idx) = rpo_pos.get(&t) {
                    if h_idx <= u_idx {
                        loops.push((h_idx, u_idx));
                    }
                }
            }
        }
        for inst in &block.insts {
            if inst.opcode == OP_SELECTION_MERGE && !inst.words.is_empty() {
                if let Some(&m_idx) = rpo_pos.get(&inst.words[0]) {
                    if m_idx > u_idx {
                        selections.push((u_idx, m_idx));
                    }
                }
            }
        }
    }

    // 2. Collect def_blk, def_pos, global last use, per-block const last use, and Private/Function var liveness.
    let mut def_blk: HashMap<u32, usize> = HashMap::new();
    let mut def_pos: HashMap<u32, (usize, usize)> = HashMap::new();
    let mut phi_defs: HashSet<u32> = HashSet::new();
    let mut last_use: HashMap<u32, (usize, usize)> = HashMap::new();
    let mut per_blk_const_last: HashMap<(usize, u32), usize> = HashMap::new();
    let mut priv_var_ids: HashSet<u32> = module
        .global_vars
        .iter()
        .filter(|gv| matches!(gv.storage_class, SC_PRIVATE | SC_WORKGROUP))
        .map(|gv| gv.id)
        .collect();
    let mut ptr_root: HashMap<u32, u32> = HashMap::new();
    let mut priv_first_blk: HashMap<u32, usize> = HashMap::new();
    let mut priv_last_use: HashMap<u32, (usize, usize)> = HashMap::new();

    for (blk_idx, &lbl) in rpo.iter().enumerate() {
        let Some(block) = block_map.get(&lbl) else {
            continue;
        };
        let blk_last_ii = block.insts.len().saturating_sub(1);

        for (ii, bi) in block.insts.iter().enumerate() {
            if bi.opcode == OP_VARIABLE && bi.words.len() >= 3 && bi.words[2] == SC_FUNCTION {
                priv_var_ids.insert(bi.words[1]);
            } else if matches!(bi.opcode, OP_ACCESS_CHAIN | OP_IN_BOUNDS_ACCESS_CHAIN)
                && bi.words.len() >= 3
            {
                let base = bi.words[2];
                let root = ptr_root.get(&base).copied().unwrap_or(base);
                ptr_root.insert(bi.words[1], root);
            } else if bi.opcode == OP_LOAD && bi.words.len() >= 3 {
                let p = bi.words[2];
                let root = ptr_root.get(&p).copied().unwrap_or(p);
                if priv_var_ids.contains(&root) {
                    priv_first_blk.entry(root).or_insert(blk_idx);
                    priv_last_use.insert(root, (blk_idx, ii));
                }
            } else if bi.opcode == OP_STORE && bi.words.len() >= 2 {
                let p = bi.words[0];
                let root = ptr_root.get(&p).copied().unwrap_or(p);
                if priv_var_ids.contains(&root) {
                    priv_first_blk.entry(root).or_insert(blk_idx);
                    priv_last_use.insert(root, (blk_idx, ii));
                }
            }
            let is_no_def = matches!(
                bi.opcode,
                OP_STORE
                    | OP_BRANCH
                    | OP_BRANCH_CONDITIONAL
                    | OP_RETURN
                    | OP_KILL
                    | OP_DEMOTE_TO_HELPER
                    | OP_SELECTION_MERGE
                    | OP_LOOP_MERGE
                    | OP_VARIABLE
            );
            if !is_no_def && bi.words.len() >= 2 {
                def_blk.entry(bi.words[1]).or_insert(blk_idx);
                def_pos.entry(bi.words[1]).or_insert((blk_idx, ii));
                let ssa_end = match bi.opcode {
                    OP_COMPOSITE_EXTRACT => 3.min(bi.words.len()),
                    OP_VECTOR_SHUFFLE | OP_COMPOSITE_INSERT => 4.min(bi.words.len()),
                    _ => bi.words.len(),
                };
                for (wi, &w) in bi.words[2..ssa_end].iter().enumerate() {
                    if matches!(bi.opcode, OP_IMAGE_FETCH | OP_IMAGE_SAMPLE_IMPLICIT_LOD | OP_IMAGE_SAMPLE_EXPLICIT_LOD) && wi == 2 {
                        continue; // skip ImageOperands literal bitmask
                    }
                    if module.consts.contains_key(&w) {
                        per_blk_const_last.insert((blk_idx, w), ii);
                    } else {
                        last_use.insert(w, (blk_idx, ii));
                    }
                }
            } else {
                for &w in &bi.words {
                    if module.consts.contains_key(&w) {
                        per_blk_const_last.insert((blk_idx, w), ii);
                    } else {
                        last_use.insert(w, (blk_idx, ii));
                    }
                }
            }
        }

        if let Some(phis) = raw_phis.get(&lbl) {
            for (phi_res, incomings) in phis {
                phi_defs.insert(*phi_res);
                def_blk.entry(*phi_res).or_insert(blk_idx);
                for &(val_id, pred_lbl) in incomings {
                    if let Some(&p_idx) = rpo_pos.get(&pred_lbl) {
                        let p_last = block_map
                            .get(&pred_lbl)
                            .map(|b| b.insts.len().saturating_sub(1))
                            .unwrap_or(0);
                        if module.consts.contains_key(&val_id) {
                            per_blk_const_last.insert((p_idx, val_id), p_last);
                        } else {
                            last_use
                                .entry(val_id)
                                .and_modify(|e| {
                                    if (p_idx, p_last) > *e {
                                        *e = (p_idx, p_last);
                                    }
                                })
                                .or_insert((p_idx, p_last));
                        }
                    }
                    // Phi incoming values are consumed in predecessor edge copies above.
                }
            }
        }
    }

    let mut schedule: HashMap<(usize, usize), Vec<u32>> = HashMap::new();

    // 3. Reclaim per-block constants at their last use in each block.
    for ((blk_idx, cid), ii) in per_blk_const_last {
        schedule.entry((blk_idx, ii)).or_default().push(cid);
    }

    // 4. Reclaim non-constant SSA defs (including non-loop phis and unused defs) at their loop-extended last use.
    for (&id, &(mut lu_blk, mut lu_ii)) in &last_use {
        let Some(&db) = def_blk.get(&id) else {
            continue;
        };
        let is_phi = phi_defs.contains(&id);
        let mut changed = true;
        while changed {
            changed = false;
            for &(h, l) in &loops {
                let inside_loop_phi = is_phi && db == h;
                let crosses_loop = db < h && lu_blk >= h && lu_blk <= l;
                if inside_loop_phi || crosses_loop {
                    let latch_last = rpo
                        .get(l)
                        .and_then(|lbl| block_map.get(lbl))
                        .map(|b| b.insts.len().saturating_sub(1))
                        .unwrap_or(0);
                    if (l, latch_last) > (lu_blk, lu_ii) {
                        lu_blk = l;
                        lu_ii = latch_last;
                        changed = true;
                    }
                }
            }
            for &(h, m) in &selections {
                if db < h && lu_blk > h && lu_blk < m {
                    let merge_last = rpo
                        .get(m)
                        .and_then(|lbl| block_map.get(lbl))
                        .map(|b| b.insts.len().saturating_sub(1))
                        .unwrap_or(0);
                    if (m, merge_last) > (lu_blk, lu_ii) {
                        lu_blk = m;
                        lu_ii = merge_last;
                        changed = true;
                    }
                }
            }
        }
        schedule.entry((lu_blk, lu_ii)).or_default().push(id);
    }
    for (&id, &(db, dii)) in &def_pos {
        if !last_use.contains_key(&id) && !phi_defs.contains(&id) {
            schedule.entry((db, dii)).or_default().push(id);
        }
    }

    // 5. Reclaim Private / Function variable backing registers at their loop-extended last use.
    for (&var_id, &(mut lu_blk, mut lu_ii)) in &priv_last_use {
        let fb = *priv_first_blk.get(&var_id).unwrap_or(&0);
        let mut changed = true;
        while changed {
            changed = false;
            for &(h, l) in &loops {
                if fb <= l && lu_blk >= h {
                    let latch_last = rpo
                        .get(l)
                        .and_then(|lbl| block_map.get(lbl))
                        .map(|b| b.insts.len().saturating_sub(1))
                        .unwrap_or(0);
                    if (l, latch_last) > (lu_blk, lu_ii) {
                        lu_blk = l;
                        lu_ii = latch_last;
                        changed = true;
                    }
                }
            }
            for &(h, m) in &selections {
                if fb <= m && lu_blk > h && lu_blk < m {
                    let merge_last = rpo
                        .get(m)
                        .and_then(|lbl| block_map.get(lbl))
                        .map(|b| b.insts.len().saturating_sub(1))
                        .unwrap_or(0);
                    if (m, merge_last) > (lu_blk, lu_ii) {
                        lu_blk = m;
                        lu_ii = merge_last;
                        changed = true;
                    }
                }
            }
        }
        if reclaim_priv {
            schedule.entry((lu_blk, lu_ii)).or_default().push(var_id);
        }
    }

    schedule
}

fn reclaim_dead_ids(
    dead_ids: &[u32],
    vals: &mut HashMap<u32, Val>,
    private_vals: &mut HashMap<u32, Val>,
    ptrs: &mut HashMap<u32, PtrTarget>,
    ra: &mut RegAlloc,
) {
    let mut candidates: Vec<u8> = Vec::new();
    for id in dead_ids {
        for removed in [vals.remove(id), private_vals.remove(id)] {
            if let Some(v) = removed {
                match v {
                    Val::Scalar(r) => candidates.push(r),
                    Val::Vec(regs) => candidates.extend(regs),
                    Val::Mat4(cols) => {
                        for c in cols {
                            candidates.extend(c);
                        }
                    }
                }
            }
        }
        if matches!(ptrs.get(id), Some(PtrTarget::Ssbo { elem_index_reg: Some(_), .. })) {
            if let Some(PtrTarget::Ssbo { elem_index_reg: Some(er), .. }) = ptrs.remove(id) {
                candidates.push(er);
            }
        }
    }
    if candidates.is_empty() {
        return;
    }
    for r in candidates {
        let still_live = vals.values().chain(private_vals.values()).any(|v| match v {
            Val::Scalar(vr) => *vr == r,
            Val::Vec(regs) => regs.contains(&r),
            Val::Mat4(cols) => cols.iter().any(|c| c.contains(&r)),
        }) || ptrs.values().any(|p| match p {
            PtrTarget::FunctionLocal { regs } => regs.contains(&r),
            PtrTarget::Ssbo { elem_index_reg: Some(er), .. } => *er == r,
            _ => false,
        });
        if !still_live {
            ra.free_reg(r);
        }
    }
}

fn replace_reg_in_state(
    old_r: u8,
    new_r: u8,
    vals: &mut HashMap<u32, Val>,
    private_vals: &mut HashMap<u32, Val>,
    ptrs: &mut HashMap<u32, PtrTarget>,
) {
    let rewrite = |v: &mut Val| match v {
        Val::Scalar(r) => {
            if *r == old_r {
                *r = new_r;
            }
        }
        Val::Vec(regs) => {
            for r in regs.iter_mut() {
                if *r == old_r {
                    *r = new_r;
                }
            }
        }
        Val::Mat4(cols) => {
            for c in cols.iter_mut() {
                for r in c.iter_mut() {
                    if *r == old_r {
                        *r = new_r;
                    }
                }
            }
        }
    };
    for v in vals.values_mut() {
        rewrite(v);
    }
    for v in private_vals.values_mut() {
        rewrite(v);
    }
    for p in ptrs.values_mut() {
        match p {
            PtrTarget::FunctionLocal { regs } => {
                for r in regs.iter_mut() {
                    if *r == old_r {
                        *r = new_r;
                    }
                }
            }
            PtrTarget::Ssbo {
                elem_index_reg: Some(er),
                ..
            } => {
                if *er == old_r {
                    *er = new_r;
                }
            }
            _ => {}
        }
    }
}

fn alloc_contig_or_defrag(
    count: usize,
    phi_scratch_reg: u8,
    allow_defrag: bool,
    module: &SpirvModule,
    vals: &mut HashMap<u32, Val>,
    private_vals: &mut HashMap<u32, Val>,
    ptrs: &mut HashMap<u32, PtrTarget>,
    ra: &mut RegAlloc,
    cf: &mut ControlFlowEmitter,
    need_sy: &mut bool,
) -> Result<Vec<u8>, String> {
    if let Ok(v) = ra.alloc_vec_contig(count) {
        return Ok(v);
    }
    evict_cached_consts(module, vals, private_vals, ptrs, ra);
    ra.gc_unreferenced(phi_scratch_reg, vals, private_vals, ptrs);
    if let Ok(v) = ra.alloc_vec_contig(count) {
        return Ok(v);
    }
    // 1-step defragmenter for contiguous pairs (only when safe in entry block 0 — mutating global
    // vals/private_vals/ptrs inside a conditional branch arm corrupts sibling/merge blocks).
    if allow_defrag && count == 2 && ra.free_count() >= 2 {
        let mut free_regs = Vec::new();
        for r in ra.start_reg..ra.limit {
            if !ra.is_used(r) {
                free_regs.push(r);
            }
        }
        for &f in &free_regs {
            for cand in [f.wrapping_add(1), f.wrapping_sub(1)] {
                if cand >= ra.start_reg && cand < ra.limit && cand != phi_scratch_reg && ra.is_used(cand) {
                    if let Some(&dst) = free_regs.iter().find(|&&x| x != f && x != cand) {
                        ra.mark_used(dst);
                        emit_instr_sync(cf, need_sy, mov_u32_gpr(dst, cand));
                        emit_alu_nops(cf);
                        replace_reg_in_state(cand, dst, vals, private_vals, ptrs);
                        ra.free_reg(cand);
                        if let Ok(v) = ra.alloc_vec_contig(2) {
                            return Ok(v);
                        }
                    }
                }
            }
        }
    }
    ra.alloc_vec_contig(count)
}

fn evict_cached_consts(
    module: &SpirvModule,
    vals: &mut HashMap<u32, Val>,
    private_vals: &mut HashMap<u32, Val>,
    ptrs: &mut HashMap<u32, PtrTarget>,
    ra: &mut RegAlloc,
) {
    let const_ids: Vec<u32> = vals
        .keys()
        .copied()
        .filter(|id| module.consts.contains_key(id))
        .collect();
    if !const_ids.is_empty() {
        reclaim_dead_ids(&const_ids, vals, private_vals, ptrs, ra);
    }
}

/// Emit `nop` hazard barrier (3 cycles for Gen8 ALU->ALU).
#[inline]
fn emit_alu_nops(cf: &mut ControlFlowEmitter) {
    cf.emit_raw(nop_rpt(2)); // 3 NOP cycles in 1 instruction!
}

/// Emit a predicate write `cmps.u.ne p0.x, cond_reg, 0` + 5 NOP cycles for predicate latency.
#[inline]
fn emit_set_pred_p0x(cf: &mut ControlFlowEmitter, need_sy: &mut bool, cond_reg: u8) {
    emit_instr_sync(
        cf,
        need_sy,
        cmps_u(
            CmpCond::Ne,
            REG_P0_X,
            MultiSrc::Gpr(cond_reg),
            MultiSrc::Imm11(0),
        ),
    );
    cf.emit_raw(nop_rpt(5));
}

fn emit_instr_sync(cf: &mut ControlFlowEmitter, need_sy: &mut bool, mut ins: u64) {
    if *need_sy {
        ins = with_sy(ins);
        *need_sy = false;
    }
    cf.emit_raw(ins);
}

fn materialize_val(
    id: u32,
    module: &SpirvModule,
    vals: &mut HashMap<u32, Val>,
    ra: &mut RegAlloc,
    cf: &mut ControlFlowEmitter,
    need_sy: &mut bool,
) -> Result<Val, String> {
    if let Some(v) = vals.get(&id) {
        return Ok(v.clone());
    }
    if let Some(c) = module.consts.get(&id) {
        match c {
            SpirvConst::Scalar(v) => {
                let r = ra.alloc_scalar()?;
                emit_instr_sync(cf, need_sy, mov_u32_imm(r, *v as u32));
                emit_alu_nops(cf);
                let val = Val::Scalar(r);
                vals.insert(id, val.clone());
                return Ok(val);
            }
            SpirvConst::Bool(b) => {
                let r = ra.alloc_scalar()?;
                emit_instr_sync(cf, need_sy, mov_u32_imm(r, if *b { 1 } else { 0 }));
                emit_alu_nops(cf);
                let val = Val::Scalar(r);
                vals.insert(id, val.clone());
                return Ok(val);
            }
            SpirvConst::SpecScalar { default, .. } => {
                let r = ra.alloc_scalar()?;
                emit_instr_sync(cf, need_sy, mov_u32_imm(r, *default as u32));
                emit_alu_nops(cf);
                let val = Val::Scalar(r);
                vals.insert(id, val.clone());
                return Ok(val);
            }
            SpirvConst::Null(ty_id) | SpirvConst::Undef(ty_id) => {
                let (cnt, _) = type_components(module, *ty_id);
                if cnt == 1 {
                    let r = ra.alloc_scalar()?;
                    emit_instr_sync(cf, need_sy, mov_u32_imm(r, 0));
                    emit_alu_nops(cf);
                    let val = Val::Scalar(r);
                    vals.insert(id, val.clone());
                    return Ok(val);
                } else {
                    let regs = ra.alloc_vec(cnt as usize)?;
                    for &r in &regs {
                        emit_instr_sync(cf, need_sy, mov_u32_imm(r, 0));
                    }
                    emit_alu_nops(cf);
                    let val = Val::Vec(regs);
                    vals.insert(id, val.clone());
                    return Ok(val);
                }
            }
            SpirvConst::Composite(elems) => {
                let regs = ra.alloc_vec(elems.len().clamp(1, 4))?;
                for (i, &elem_id) in elems.iter().take(regs.len()).enumerate() {
                    let bits = resolve_const_u32(module, elem_id).unwrap_or(0);
                    emit_instr_sync(cf, need_sy, mov_f32_imm(regs[i], f32::from_bits(bits)));
                }
                emit_alu_nops(cf);
                let val = Val::Vec(regs);
                vals.insert(id, val.clone());
                return Ok(val);
            }
        }
    }
    let prod = module
        .functions
        .values()
        .flat_map(|f| f.blocks.iter())
        .flat_map(|b| b.insts.iter())
        .find(|ins| ins.words.get(1) == Some(&id) || ins.words.first() == Some(&id))
        .map(|ins| format!("op={} words={:?}", ins.opcode, &ins.words[..ins.words.len().min(6)]))
        .unwrap_or_else(|| {
            if let Some(v) = module.vars.get(&id) {
                format!("var storage={}", v.storage_class)
            } else {
                "no-producer".to_string()
            }
        });
    Err(format!("unresolved SPIR-V SSA id %{id} ({prod})"))
}

fn emit_glsl450(
    ext_op: u32,
    args: &[u32],
    module: &SpirvModule,
    vals: &mut HashMap<u32, Val>,
    ra: &mut RegAlloc,
    cf: &mut ControlFlowEmitter,
    need_sy: &mut bool,
) -> Result<Val, String> {
    if *need_sy {
        cf.emit_raw(with_sy(nop()));
        *need_sy = false;
    }
    // Helper: construct AluLowerer STRICTLY AFTER all materialize_val() and dst allocations
    // so scratch registers NEVER overlap operands or dst registers.
    let make_alu = |ra: &mut RegAlloc, need_scratch: u8| -> Result<AluLowerer, String> {
        let sb = ra.highest_live();
        let need = need_scratch.max(1);
        if sb.saturating_add(need) > ra.limit {
            return Err(format!(
                "exceeded ir3 register file budget ({}) for GLSL scratch: base={} need={}",
                ra.limit, sb, need
            ));
        }
        ra.max_reg_used = ra.max_reg_used.max(sb.saturating_add(need));
        Ok(AluLowerer::new(sb, ra.limit))
    };

    let (res, alu) = match ext_op {
        1 | 2 | 3 | 5 | 6 | 7 | SQRT | INVERSE_SQRT | FABS | FLOOR | CEIL | FRACT | SIN | COS | EXP | EXP2 | LOG | LOG2 => {
            let a = materialize_val(args[0], module, vals, ra, cf, need_sy)?;
            let av = a.as_vec();
            let dst = if matches!(a, Val::Scalar(_)) {
                let r = ra.alloc_scalar()?;
                vec![r]
            } else {
                ra.alloc_vec(av.len())?
            };
            let mut alu = make_alu(ra, 4)?;
            for i in 0..dst.len() {
                alu.reset_scratch();
                match ext_op {
                    SQRT => alu.sqrt(dst[i], av[i]),
                    INVERSE_SQRT => alu.inversesqrt(dst[i], av[i]),
                    1 | 2 | 3 => alu.floor(dst[i], av[i]),
                    5 | FABS => alu.fabs(dst[i], av[i]),
                    6 => alu.fsign(dst[i], av[i]),
                    7 => alu.fclamp(dst[i], av[i], av[i], av[i]),
                    FLOOR => alu.floor(dst[i], av[i]),
                    CEIL => alu.ceil(dst[i], av[i]),
                    FRACT => alu.fract(dst[i], av[i]),
                    SIN => alu.sin(dst[i], av[i]),
                    COS => alu.cos(dst[i], av[i]),
                    EXP => alu.exp(dst[i], av[i]),
                    EXP2 => alu.exp2(dst[i], av[i]),
                    LOG => alu.log(dst[i], av[i]),
                    LOG2 => alu.log2(dst[i], av[i]),
                    _ => unreachable!(),
                }
            }
            alu.flush_ss();
            let v = if matches!(a, Val::Scalar(_)) {
                Val::Scalar(dst[0])
            } else {
                Val::Vec(dst)
            };
            (v, alu)
        }
        38 | 39 | 41 | 42 | 79 | 80 | FMIN | FMAX | POW | STEP => {
            let a = materialize_val(args[0], module, vals, ra, cf, need_sy)?;
            let b = materialize_val(args[1], module, vals, ra, cf, need_sy)?;
            let av = a.as_vec();
            let bv = b.as_vec();
            let n = av.len().max(bv.len());
            let dst = if n == 1 && matches!(a, Val::Scalar(_)) {
                vec![ra.alloc_scalar()?]
            } else {
                ra.alloc_vec(n)?
            };
            let mut alu = make_alu(ra, 4)?;
            for i in 0..n {
                alu.reset_scratch();
                let ai = av[i.min(av.len() - 1)];
                let bi = bv[i.min(bv.len() - 1)];
                match ext_op {
                    38 => alu.umin(dst[i], ai, bi),
                    39 => alu.smin(dst[i], ai, bi),
                    79 | FMIN => alu.fmin(dst[i], ai, bi),
                    41 => alu.umax(dst[i], ai, bi),
                    42 => alu.smax(dst[i], ai, bi),
                    80 | FMAX => alu.fmax(dst[i], ai, bi),
                    POW => alu.pow(dst[i], ai, bi),
                    STEP => alu.step(dst[i], ai, bi),
                    _ => unreachable!(),
                }
            }
            alu.flush_ss();
            let v = if n == 1 && matches!(a, Val::Scalar(_)) {
                Val::Scalar(dst[0])
            } else {
                Val::Vec(dst)
            };
            (v, alu)
        }
        44 | 45 | 81 | FCLAMP | FMIX | SMOOTH_STEP | FMA => {
            let a = materialize_val(args[0], module, vals, ra, cf, need_sy)?;
            let b = materialize_val(args[1], module, vals, ra, cf, need_sy)?;
            let c = materialize_val(args[2], module, vals, ra, cf, need_sy)?;
            let av = a.as_vec();
            let bv = b.as_vec();
            let cv = c.as_vec();
            let n = av.len().max(bv.len()).max(cv.len());
            let dst = if n == 1 && matches!(a, Val::Scalar(_)) {
                vec![ra.alloc_scalar()?]
            } else {
                ra.alloc_vec(n)?
            };
            let need_s = if ext_op == SMOOTH_STEP { 12 } else { 4 };
            let mut alu = make_alu(ra, need_s)?;
            for i in 0..n {
                alu.reset_scratch();
                let ai = av[i.min(av.len() - 1)];
                let bi = bv[i.min(bv.len() - 1)];
                let ci = cv[i.min(cv.len() - 1)];
                match ext_op {
                    44 => {
                        let t = alu.alloc_scratch();
                        alu.umax(t, ai, bi);
                        alu.umin(dst[i], t, ci);
                    }
                    45 => {
                        let t = alu.alloc_scratch();
                        alu.smax(t, ai, bi);
                        alu.smin(dst[i], t, ci);
                    }
                    81 | FCLAMP => alu.fclamp(dst[i], ai, bi, ci),
                    FMIX => alu.fmix(dst[i], ai, bi, ci),
                    SMOOTH_STEP => alu.smoothstep(dst[i], ai, bi, ci),
                    FMA => alu.fma(dst[i], ai, bi, ci),
                    _ => unreachable!(),
                }
            }
            alu.flush_ss();
            let v = if n == 1 && matches!(a, Val::Scalar(_)) {
                Val::Scalar(dst[0])
            } else {
                Val::Vec(dst)
            };
            (v, alu)
        }
        LENGTH => {
            let a = materialize_val(args[0], module, vals, ra, cf, need_sy)?;
            let av = a.as_vec();
            let dst = ra.alloc_scalar()?;
            let mut alu = make_alu(ra, 4)?;
            let d = alu.alloc_scratch();
            match av.len() {
                2 => {
                    alu.dot2(d, [av[0], av[1]], [av[0], av[1]]);
                    alu.sqrt(dst, d);
                }
                3 => {
                    alu.dot3(d, [av[0], av[1], av[2]], [av[0], av[1], av[2]]);
                    alu.sqrt(dst, d);
                }
                4 => {
                    alu.dot4(
                        d,
                        [av[0], av[1], av[2], av[3]],
                        [av[0], av[1], av[2], av[3]],
                    );
                    alu.sqrt(dst, d);
                }
                _ => alu.fabs(dst, av[0]),
            }
            alu.flush_ss();
            (Val::Scalar(dst), alu)
        }
        DISTANCE => {
            let a = materialize_val(args[0], module, vals, ra, cf, need_sy)?;
            let b = materialize_val(args[1], module, vals, ra, cf, need_sy)?;
            let av = a.as_vec();
            let bv = b.as_vec();
            let dst = ra.alloc_scalar()?;
            let mut alu = make_alu(ra, 6)?;
            if av.len() == 3 && bv.len() == 3 {
                let d0 = alu.alloc_scratch();
                let d1 = alu.alloc_scratch();
                let d2 = alu.alloc_scratch();
                let sq = alu.alloc_scratch();
                alu.fsub(d0, av[0], bv[0]);
                alu.fsub(d1, av[1], bv[1]);
                alu.fsub(d2, av[2], bv[2]);
                alu.dot3(sq, [d0, d1, d2], [d0, d1, d2]);
                alu.sqrt(dst, sq);
            } else {
                let t = alu.alloc_scratch();
                alu.fsub(t, av[0], bv[0]);
                alu.fabs(dst, t);
            }
            alu.flush_ss();
            (Val::Scalar(dst), alu)
        }
        CROSS => {
            let av = materialize_val(args[0], module, vals, ra, cf, need_sy)?.as_vec4();
            let bv = materialize_val(args[1], module, vals, ra, cf, need_sy)?.as_vec4();
            let dst = ra.alloc_vec(3)?;
            let mut alu = make_alu(ra, 6)?;
            alu.cross(
                [dst[0], dst[1], dst[2]],
                [av[0], av[1], av[2]],
                [bv[0], bv[1], bv[2]],
            );
            alu.flush_ss();
            (Val::Vec(dst), alu)
        }
        NORMALIZE => {
            let a = materialize_val(args[0], module, vals, ra, cf, need_sy)?;
            let av = a.as_vec();
            let dst = ra.alloc_vec(av.len())?;
            let mut alu = make_alu(ra, 4)?;
            if av.len() == 3 {
                alu.normalize3([dst[0], dst[1], dst[2]], [av[0], av[1], av[2]]);
            } else {
                let len = alu.alloc_scratch();
                let inv = alu.alloc_scratch();
                match av.len() {
                    2 => alu.dot2(len, [av[0], av[1]], [av[0], av[1]]),
                    4 => alu.dot4(len, [av[0], av[1], av[2], av[3]], [av[0], av[1], av[2], av[3]]),
                    _ => alu.fmul(len, av[0], av[0]),
                }
                alu.inversesqrt(inv, len);
                for i in 0..dst.len() {
                    alu.fmul(dst[i], av[i], inv);
                }
            }
            alu.flush_ss();
            (Val::Vec(dst), alu)
        }
        REFLECT => {
            let i_v = materialize_val(args[0], module, vals, ra, cf, need_sy)?.as_vec4();
            let n_v = materialize_val(args[1], module, vals, ra, cf, need_sy)?.as_vec4();
            let dst = ra.alloc_vec(3)?;
            let mut alu = make_alu(ra, 6)?;
            let d = alu.alloc_scratch();
            let two_d = alu.alloc_scratch();
            alu.dot3(d, [n_v[0], n_v[1], n_v[2]], [i_v[0], i_v[1], i_v[2]]);
            alu.fadd(two_d, d, d);
            for c in 0..3 {
                let scaled = alu.alloc_scratch();
                alu.fmul(scaled, two_d, n_v[c]);
                alu.fsub(dst[c], i_v[c], scaled);
            }
            alu.flush_ss();
            (Val::Vec(dst), alu)
        }
        PACK_HALF_2X16 => {
            let v = materialize_val(args[0], module, vals, ra, cf, need_sy)?.as_vec();
            let dst = ra.alloc_scalar()?;
            let mut alu = make_alu(ra, 4)?;
            alu.pack_half_2x16(dst, v[0], *v.get(1).unwrap_or(&v[0]));
            alu.flush_ss();
            (Val::Scalar(dst), alu)
        }
        _ => return Err(format!("unsupported GLSL.std.450 opcode {ext_op}")),
    };

    // Emit AluLowerer instructions with safe ALU spacing
    for ins in alu.code {
        cf.emit_raw(ins);
        // Ensure no back-to-back ALU hazard between dependent scalar ops inside AluLowerer
        if (ins >> 61) != 0 {
            cf.emit_raw(nop_rpt(2));
        }
    }
    Ok(res)
}

/// Build a `CfgGraph`, map of `block_label -> Vec<PhiNode>` (pre-allocating phi dst regs),
/// and set of merge-block labels (which receive `(jp)` join-point flag on Adreno `ir3`).
fn prepare_cfg_and_phis(
    blocks: &[crate::decoder::SpirvBlock],
    ra: &mut RegAlloc,
    vals: &mut HashMap<u32, Val>,
) -> Result<(CfgGraph, HashMap<u32, Vec<(u32, Vec<(u32, u32)>)>>, HashSet<u32>), String> {
    let mut cfg = CfgGraph::new();
    let mut merge_labels: HashSet<u32> = HashSet::new();
    let mut raw_phis: HashMap<u32, Vec<(u32, Vec<(u32, u32)>)>> = HashMap::new();

    for b in blocks {
        cfg.add_block(b.label_id);
        for inst in &b.insts {
            match inst.opcode {
                OP_SELECTION_MERGE if !inst.words.is_empty() => {
                    cfg.set_selection_merge(b.label_id, inst.words[0]);
                    merge_labels.insert(inst.words[0]);
                }
                OP_LOOP_MERGE if inst.words.len() >= 2 => {
                    cfg.set_loop_merge(b.label_id, inst.words[0], inst.words[1]);
                    merge_labels.insert(inst.words[0]);
                    merge_labels.insert(b.label_id);
                }
                OP_BRANCH if !inst.words.is_empty() => {
                    cfg.add_edge(b.label_id, inst.words[0]);
                }
                OP_BRANCH_CONDITIONAL if inst.words.len() >= 3 => {
                    cfg.add_edge(b.label_id, inst.words[1]);
                    cfg.add_edge(b.label_id, inst.words[2]);
                }
                OP_PHI if inst.words.len() >= 4 => {
                    let res_id = inst.words[1];
                    let dst = ra.alloc_scalar()?;
                    vals.insert(res_id, Val::Scalar(dst));
                    let mut pairs = Vec::new();
                    let mut k = 2;
                    while k + 1 < inst.words.len() {
                        pairs.push((inst.words[k], inst.words[k + 1])); // (val_id, pred_label)
                        k += 2;
                    }
                    raw_phis.entry(b.label_id).or_default().push((res_id, pairs));
                }
                _ => {}
            }
        }
    }

    Ok((cfg, raw_phis, merge_labels))
}


/// Detect simple RPO-adjacent if/else diamonds `(hdr -> {b1, b2} -> merge)` that can be
/// lowered with Adreno Gen7/Gen8 `predt` / `predf` / `prede` (zero branch stack, no divergence
/// reconvergence penalty).
/// Returns:
/// - `hdr_pred_start`: `hdr_lbl -> bool` (`true` = emit `predt` first, `false` = emit `predf` first)
/// - `arm1_switch`: `arm1_lbl -> bool` (`true` = emit `predt` at arm1 end, `false` = emit `predf`)
/// - `arm2_end`: `HashSet<u32>` (`arm2_lbl` emits `prede` at end)
fn detect_predicated_diamonds(
    rpo: &[u32],
    block_map: &HashMap<u32, &crate::decoder::SpirvBlock>,
    raw_phis: &HashMap<u32, Vec<(u32, Vec<(u32, u32)>)>>,
) -> (HashMap<u32, bool>, HashMap<u32, bool>, HashSet<u32>) {
    let mut hdr_pred_start = HashMap::new();
    let mut arm1_switch = HashMap::new();
    let mut arm2_end = HashSet::new();

    for i in 0..rpo.len() {
        if i + 3 >= rpo.len() {
            break;
        }
        let hdr = rpo[i];
        let a1 = rpo[i + 1];
        let a2 = rpo[i + 2];
        let mrg = rpo[i + 3];
        let (Some(hb), Some(b1), Some(b2)) = (block_map.get(&hdr), block_map.get(&a1), block_map.get(&a2)) else {
            continue;
        };
        // Check header has OpSelectionMerge(mrg) + OpBranchConditional(_, t, f)
        let mut sel_merge = None;
        let mut br_tf = None;
        for ins in &hb.insts {
            if ins.opcode == OP_SELECTION_MERGE && !ins.words.is_empty() {
                sel_merge = Some(ins.words[0]);
            } else if ins.opcode == OP_BRANCH_CONDITIONAL && ins.words.len() >= 3 {
                br_tf = Some((ins.words[1], ins.words[2]));
            }
        }
        if sel_merge != Some(mrg) {
            continue;
        }
        let Some((t_lbl, f_lbl)) = br_tf else {
            continue;
        };
        if raw_phis.contains_key(&a1) || raw_phis.contains_key(&a2) {
            continue;
        }
        let first_is_true = if a1 == t_lbl && a2 == f_lbl {
            true
        } else if a1 == f_lbl && a2 == t_lbl {
            false
        } else {
            continue;
        };
        // Both arms must be simple straight-line blocks ending in OpBranch(mrg) with no kill/return
        let simple_to_mrg = |blk: &crate::decoder::SpirvBlock| {
            let mut has_br_mrg = false;
            for ins in &blk.insts {
                match ins.opcode {
                    OP_BRANCH if ins.words.first().copied() == Some(mrg) => has_br_mrg = true,
                    OP_BRANCH | OP_BRANCH_CONDITIONAL | OP_LOOP_MERGE | OP_SELECTION_MERGE
                    | OP_RETURN | OP_KILL | OP_DEMOTE_TO_HELPER => return false,
                    _ => {}
                }
            }
            has_br_mrg
        };
        if simple_to_mrg(b1) && simple_to_mrg(b2) {
            hdr_pred_start.insert(hdr, first_is_true);
            arm1_switch.insert(a1, !first_is_true);
            arm2_end.insert(a2);
        }
    }

    (hdr_pred_start, arm1_switch, arm2_end)
}

fn emit_edge_phi_copies(
    pred_label: u32,
    succ_label: u32,
    raw_phis: &HashMap<u32, Vec<(u32, Vec<(u32, u32)>)>>,
    module: &SpirvModule,
    vals: &mut HashMap<u32, Val>,
    ra: &mut RegAlloc,
    cf: &mut ControlFlowEmitter,
    need_sy: &mut bool,
    scratch_reg: u8,
) -> Result<(), String> {
    let Some(succ_phis) = raw_phis.get(&succ_label) else {
        return Ok(());
    };
    let mut phi_nodes = Vec::new();
    for (res_id, incoming_pairs) in succ_phis {
        let dst_reg = vals
            .get(res_id)
            .ok_or_else(|| format!("missing pre-allocated phi dst %{res_id}"))?
            .as_scalar()?;
        let mut inc_regs = Vec::new();
        for &(val_id, p_lbl) in incoming_pairs {
            if p_lbl == pred_label {
                let src_reg = materialize_val(val_id, module, vals, ra, cf, need_sy)?.as_scalar()?;
                inc_regs.push((p_lbl, src_reg));
            }
        }
        if !inc_regs.is_empty() {
            phi_nodes.push(PhiNode::new(dst_reg, inc_regs));
        }
    }
    let copies = collect_edge_copies(&phi_nodes, pred_label);
    if !copies.is_empty() {
        let copy_insns = lower_parallel_copies(&copies, scratch_reg);
        for ins in copy_insns {
            emit_instr_sync(cf, need_sy, ins);
            emit_alu_nops(cf);
        }
    }
    Ok(())
}


const OP_SWITCH: u16 = 251;
const OP_RETURN_VALUE: u16 = 254;
const OP_UNREACHABLE: u16 = 255;
const OP_IMAGE_WRITE: u16 = 99;
const OP_COPY_MEMORY: u16 = 63;
const OP_CONTROL_BARRIER: u16 = 224;
const OP_MEMORY_BARRIER: u16 = 225;
const OP_ATOMIC_STORE: u16 = 228;
const OP_LINE: u16 = 8;
const OP_NO_LINE: u16 = 317;

fn inst_has_result_id(opcode: u16, words: &[u32]) -> bool {
    if words.len() < 2 {
        return false;
    }
    !matches!(
        opcode,
        0 /* OpNop */
            | OP_LINE
            | OP_NO_LINE
            | OP_STORE
            | OP_COPY_MEMORY
            | OP_IMAGE_WRITE
            | OP_CONTROL_BARRIER
            | OP_MEMORY_BARRIER
            | OP_ATOMIC_STORE
            | OP_DEMOTE_TO_HELPER
            | OP_LOOP_MERGE
            | OP_SELECTION_MERGE
            | OP_BRANCH
            | OP_BRANCH_CONDITIONAL
            | OP_SWITCH
            | OP_KILL
            | OP_RETURN
            | OP_RETURN_VALUE
            | OP_UNREACHABLE
    )
}

fn remap_inst_operands(inst: &RawInst, id_map: &HashMap<u32, u32>) -> RawInst {
    let map = |w: u32| -> u32 { id_map.get(&w).copied().unwrap_or(w) };
    let mut words = inst.words.clone();
    match inst.opcode {
        OP_COMPOSITE_EXTRACT => {
            for w in words.iter_mut().take(3) {
                *w = map(*w);
            }
        }
        OP_COMPOSITE_INSERT | OP_VECTOR_SHUFFLE => {
            for w in words.iter_mut().take(4) {
                *w = map(*w);
            }
        }
        OP_EXT_INST => {
            for (i, w) in words.iter_mut().enumerate() {
                if i != 3 {
                    *w = map(*w);
                }
            }
        }
        OP_STORE => {
            for w in words.iter_mut().take(2) {
                *w = map(*w);
            }
        }
        OP_LOAD => {
            for w in words.iter_mut().take(3) {
                *w = map(*w);
            }
        }
        OP_VARIABLE => {
            for (i, w) in words.iter_mut().enumerate() {
                if i != 2 {
                    *w = map(*w);
                }
            }
        }
        OP_SWITCH => {
            if !words.is_empty() {
                words[0] = map(words[0]);
            }
            if words.len() > 1 {
                words[1] = map(words[1]);
            }
            let mut k = 2;
            while k + 1 < words.len() {
                // words[k] is literal selector value, words[k+1] is target label ID
                words[k + 1] = map(words[k + 1]);
                k += 2;
            }
        }
        OP_LOOP_MERGE => {
            for w in words.iter_mut().take(2) {
                *w = map(*w);
            }
        }
        OP_SELECTION_MERGE => {
            if !words.is_empty() {
                words[0] = map(words[0]);
            }
        }
        OP_BRANCH_CONDITIONAL => {
            for w in words.iter_mut().take(3) {
                *w = map(*w);
            }
        }
        OP_IMAGE_SAMPLE_IMPLICIT_LOD
        | OP_IMAGE_SAMPLE_EXPLICIT_LOD
        | OP_IMAGE_SAMPLE_DREF_IMPLICIT_LOD
        | OP_IMAGE_SAMPLE_DREF_EXPLICIT_LOD
        | OP_IMAGE_FETCH
        | OP_IMAGE_GATHER
        | OP_IMAGE_READ => {
            let mask_idx = match inst.opcode {
                OP_IMAGE_SAMPLE_DREF_IMPLICIT_LOD
                | OP_IMAGE_SAMPLE_DREF_EXPLICIT_LOD
                | OP_IMAGE_GATHER => 5,
                _ => 4,
            };
            for (i, w) in words.iter_mut().enumerate() {
                if i != mask_idx {
                    *w = map(*w);
                }
            }
        }
        OP_IMAGE_WRITE => {
            for (i, w) in words.iter_mut().enumerate() {
                if i != 3 {
                    *w = map(*w);
                }
            }
        }
        _ => {
            for w in words.iter_mut() {
                *w = map(*w);
            }
        }
    }
    RawInst {
        opcode: inst.opcode,
        words,
    }
}

/// Inline all `OpFunctionCall` instructions reachable from `entry_func_id` into `entry_func_id`.
/// Handles single-block and multi-block callees, single and multiple `OpReturnValue` paths,
/// and pointer (`in`/`out`/`inout`) parameters by direct SSA ID substitution.
fn inline_function_calls(module: &mut SpirvModule, entry_func_id: u32) {
    let mut next_id = module.bound.max(100_000);
    let mut inlined_count = 0usize;
    const MAX_INLINES: usize = 128;

    loop {
        if inlined_count >= MAX_INLINES {
            break;
        }
        let found = {
            let Some(func) = module.functions.get(&entry_func_id) else {
                break;
            };
            let mut hit = None;
            'outer: for (bi, blk) in func.blocks.iter().enumerate() {
                for (ii, inst) in blk.insts.iter().enumerate() {
                    if inst.opcode == OP_FUNCTION_CALL && inst.words.len() >= 3 {
                        let callee_id = inst.words[2];
                        if callee_id != entry_func_id {
                            if let Some(c) = module.functions.get(&callee_id) {
                                if !c.blocks.is_empty() {
                                    hit = Some((bi, ii, inst.words.clone()));
                                    break 'outer;
                                }
                            }
                        }
                    }
                }
            }
            hit
        };

        let Some((blk_idx, call_idx, call_words)) = found else {
            break;
        };
        let res_type = call_words[0];
        let res_id = call_words[1];
        let callee_id = call_words[2];
        let args = &call_words[3..];
        let callee = match module.functions.get(&callee_id) {
            Some(c) => c.clone(),
            None => break,
        };

        // Build SSA ID remap table for this call site
        let mut id_map: HashMap<u32, u32> = HashMap::new();
        for (pi, &param_id) in callee.param_ids.iter().enumerate() {
            if let Some(&arg_id) = args.get(pi) {
                id_map.insert(param_id, arg_id);
            }
        }
        for cblk in &callee.blocks {
            next_id += 1;
            id_map.insert(cblk.label_id, next_id);
            for cinst in &cblk.insts {
                if inst_has_result_id(cinst.opcode, &cinst.words) {
                    next_id += 1;
                    id_map.insert(cinst.words[1], next_id);
                }
            }
        }

        // Fast path: single-block callee with a single OpReturn / OpReturnValue at the end
        if callee.blocks.len() == 1 {
            let mut inlined_insts = Vec::with_capacity(callee.blocks[0].insts.len());
            for cinst in &callee.blocks[0].insts {
                let mapped = remap_inst_operands(cinst, &id_map);
                match mapped.opcode {
                    OP_RETURN => {}
                    OP_RETURN_VALUE if !mapped.words.is_empty() => {
                        inlined_insts.push(RawInst {
                            opcode: OP_COPY_OBJECT,
                            words: vec![res_type, res_id, mapped.words[0]],
                        });
                    }
                    _ => inlined_insts.push(mapped),
                }
            }
            if let Some(func) = module.functions.get_mut(&entry_func_id) {
                let blk = &mut func.blocks[blk_idx];
                let after = blk.insts.split_off(call_idx + 1);
                blk.insts.pop(); // remove OP_FUNCTION_CALL
                blk.insts.extend(inlined_insts);
                blk.insts.extend(after);
            }
            inlined_count += 1;
            continue;
        }

        // General path: multi-block callee (with 0, 1, or many OpReturnValue)
        let has_ret_val = callee.blocks.iter().any(|b| {
            b.insts.iter().any(|i| i.opcode == OP_RETURN_VALUE && !i.words.is_empty())
        });
        next_id += 1;
        let cont_lbl = next_id;
        let callee_entry_lbl = id_map[&callee.blocks[0].label_id];

        let mut ret_var_info: Option<(u32, u32)> = None;
        if has_ret_val {
            next_id += 1;
            let ptr_ty_id = next_id;
            next_id += 1;
            let ret_var_id = next_id;
            module.types.insert(
                ptr_ty_id,
                SpirvType::Pointer {
                    storage_class: SC_FUNCTION,
                    pointee: res_type,
                },
            );
            ret_var_info = Some((ptr_ty_id, ret_var_id));
        }

        let mut mapped_blocks = Vec::with_capacity(callee.blocks.len());
        for cblk in &callee.blocks {
            let mut new_insts = Vec::with_capacity(cblk.insts.len() + 1);
            for cinst in &cblk.insts {
                let mapped = remap_inst_operands(cinst, &id_map);
                match mapped.opcode {
                    OP_RETURN => {
                        new_insts.push(RawInst {
                            opcode: OP_BRANCH,
                            words: vec![cont_lbl],
                        });
                    }
                    OP_RETURN_VALUE if !mapped.words.is_empty() => {
                        if let Some((_, ret_var_id)) = ret_var_info {
                            new_insts.push(RawInst {
                                opcode: OP_STORE,
                                words: vec![ret_var_id, mapped.words[0]],
                            });
                        }
                        new_insts.push(RawInst {
                            opcode: OP_BRANCH,
                            words: vec![cont_lbl],
                        });
                    }
                    _ => new_insts.push(mapped),
                }
            }
            mapped_blocks.push(SpirvBlock {
                label_id: id_map[&cblk.label_id],
                insts: new_insts,
            });
        }

        if let Some(func) = module.functions.get_mut(&entry_func_id) {
            let old_lbl = func.blocks[blk_idx].label_id;
            let after = func.blocks[blk_idx].insts.split_off(call_idx + 1);
            func.blocks[blk_idx].insts.pop(); // remove OP_FUNCTION_CALL
            if let Some((ptr_ty_id, ret_var_id)) = ret_var_info {
                func.blocks[blk_idx].insts.push(RawInst {
                    opcode: OP_VARIABLE,
                    words: vec![ptr_ty_id, ret_var_id, SC_FUNCTION],
                });
            }
            func.blocks[blk_idx].insts.push(RawInst {
                opcode: OP_BRANCH,
                words: vec![callee_entry_lbl],
            });

            // Rewrite any OpPhi predecessor referencing old_lbl -> cont_lbl
            for blk in &mut func.blocks {
                for inst in &mut blk.insts {
                    if inst.opcode == OP_PHI && inst.words.len() >= 4 {
                        let mut k = 3;
                        while k < inst.words.len() {
                            if inst.words[k] == old_lbl {
                                inst.words[k] = cont_lbl;
                            }
                            k += 2;
                        }
                    }
                }
            }

            let mut cont_insts = Vec::with_capacity(after.len() + 1);
            if let Some((_, ret_var_id)) = ret_var_info {
                cont_insts.push(RawInst {
                    opcode: OP_LOAD,
                    words: vec![res_type, res_id, ret_var_id],
                });
            }
            cont_insts.extend(after);
            let cont_blk = SpirvBlock {
                label_id: cont_lbl,
                insts: cont_insts,
            };

            let mut insert_pos = blk_idx + 1;
            for mb in mapped_blocks {
                func.blocks.insert(insert_pos, mb);
                insert_pos += 1;
            }
            func.blocks.insert(insert_pos, cont_blk);
        }
        inlined_count += 1;
    }
    module.bound = next_id + 1;
}

/// Compile a SPIR-V 1.0–1.6 Vertex or Fragment shader using the unified full compiler.
pub fn compile_graphics(words: &[u32]) -> Result<CompiledGraphicsShader, String> {
    let mut module = SpirvModule::parse(words)?;
    let (stage, ep_func_id) = {
        let ep = module
            .entry_points
            .iter()
            .find(|e| matches!(e.model, ExecutionModel::Vertex | ExecutionModel::Fragment))
            .ok_or_else(|| "SPIR-V module has no Vertex or Fragment OpEntryPoint".to_string())?;
        let st = match ep.model {
            ExecutionModel::Vertex => GraphicsStage::Vertex,
            ExecutionModel::Fragment => GraphicsStage::Fragment,
            _ => unreachable!(),
        };
        (st, ep.func_id)
    };
    inline_function_calls(&mut module, ep_func_id);
    let func = module
        .functions
        .get(&ep_func_id)
        .ok_or_else(|| format!("entry point function %{} not found", ep_func_id))?;

    // Collect VS VFD inputs & global variables
    let mut vs_input_attrs: Vec<VsInputAttr> = Vec::new();
    let mut uses_vertex_index = false;
    let mut uses_instance_index = false;
    let mut uses_frag_coord = false;
    let mut uses_front_facing = false;
    let mut ptrs: HashMap<u32, PtrTarget> = HashMap::new();

    for gv in &module.global_vars {
        let dec = module.decorations.get(&gv.id);
        let (comps, is_int) = type_components(&module, gv.pointee_type_id);
        match gv.storage_class {
            SC_INPUT => {
                if let Some(b) = dec.and_then(|d| d.builtin) {
                    if b == BUILTIN_VERTEX_INDEX {
                        uses_vertex_index = true;
                        ptrs.insert(gv.id, PtrTarget::InVertexIndex);
                    } else if b == BUILTIN_INSTANCE_INDEX {
                        uses_instance_index = true;
                        ptrs.insert(gv.id, PtrTarget::InInstanceIndex);
                    } else {
                        if stage == GraphicsStage::Fragment && b == BUILTIN_FRAG_COORD {
                            uses_frag_coord = true;
                        } else if stage == GraphicsStage::Fragment && b == BUILTIN_FRONT_FACING {
                            uses_front_facing = true;
                        }
                        ptrs.insert(gv.id, PtrTarget::BuiltIn { builtin: b, comp: None });
                    }
                } else if let Some(loc) = dec.and_then(|d| d.location) {
                    if stage == GraphicsStage::Vertex {
                        vs_input_attrs.push(VsInputAttr {
                            location: loc,
                            components: comps,
                            is_int,
                            gpr_base: 0,
                        });
                    }
                    let flat = stage == GraphicsStage::Fragment && dec.map(|d| d.flat).unwrap_or(false);
                    ptrs.insert(gv.id, PtrTarget::InLocation { location: loc, comps, comp: None, flat });
                } else {
                    ptrs.insert(gv.id, PtrTarget::Private { var_id: gv.id, ty_id: gv.pointee_type_id, comp: None });
                }
            }
            SC_OUTPUT => {
                if dec.and_then(|d| d.builtin) == Some(BUILTIN_POSITION) {
                    ptrs.insert(gv.id, PtrTarget::OutPosition { comp: None });
                } else if stage == GraphicsStage::Fragment
                    && dec.and_then(|d| d.builtin) == Some(BUILTIN_FRAG_DEPTH)
                {
                    ptrs.insert(gv.id, PtrTarget::OutFragDepth);
                } else if let Some(loc) = dec.and_then(|d| d.location) {
                    ptrs.insert(gv.id, PtrTarget::OutLocation { location: loc, comps, comp: None });
                } else if matches!(module.types.get(&gv.pointee_type_id), Some(SpirvType::Struct { .. })) {
                    ptrs.insert(gv.id, PtrTarget::OutPosition { comp: None });
                } else {
                    ptrs.insert(gv.id, PtrTarget::Private { var_id: gv.id, ty_id: gv.pointee_type_id, comp: None });
                }
            }
            SC_PRIVATE | SC_WORKGROUP => {
                ptrs.insert(
                    gv.id,
                    PtrTarget::Private {
                        var_id: gv.id,
                        ty_id: gv.pointee_type_id,
                        comp: None,
                    },
                );
            }
            SC_PUSH_CONSTANT => {
                ptrs.insert(
                    gv.id,
                    PtrTarget::PushConstant {
                        dword_offset: 0,
                        ty_id: gv.pointee_type_id,
                    },
                );
            }
            SC_UNIFORM | SC_STORAGE_BUFFER => {
                let set = dec.and_then(|d| d.descriptor_set).unwrap_or(0);
                let binding = dec.and_then(|d| d.binding).unwrap_or(0);
                ptrs.insert(
                    gv.id,
                    PtrTarget::UniformBuf {
                        set,
                        binding,
                        byte_offset: 0,
                        ty_id: gv.pointee_type_id,
                    },
                );
            }
            SC_UNIFORM_CONSTANT => {
                let set = dec.and_then(|d| d.descriptor_set).unwrap_or(0);
                let binding = dec.and_then(|d| d.binding).unwrap_or(0);
                ptrs.insert(gv.id, PtrTarget::SampledImage { set, binding });
            }
            _ => {}
        }
    }

    // Build VFD layout for VS
    let vfd_layout = if stage == GraphicsStage::Vertex {
        VfdLayout::build(&vs_input_attrs, uses_vertex_index, uses_instance_index)
    } else {
        VfdLayout::build(&[], false, false)
    };
    let mut vfd_loc_to_gpr: HashMap<u32, u8> = HashMap::new();
    let mut vfd_inputs_out: Vec<VsInputAttr> = Vec::new();
    for slot in &vfd_layout.slots {
        vfd_loc_to_gpr.insert(slot.location, slot.gpr_base);
        vfd_inputs_out.push(VsInputAttr {
            location: slot.location,
            components: slot.components,
            is_int: slot.is_int,
            gpr_base: slot.gpr_base,
        });
    }

    // Check if FS has any non-builtin location inputs (`ij_persp_pixel` needed at r0.xy)
    let has_fs_loc_inputs = stage == GraphicsStage::Fragment
        && ptrs
            .values()
            .any(|t| matches!(*t, PtrTarget::InLocation { .. }));

    // Reserve consecutive vec4 GPRs for all VS output locations 0..7 right after pos_gpr,
    // and for FS sysvals FIRST starting at r0.x (required by A7XX/A8XX SP_PS_CNTL_1.SYSVAL_REGS_COUNT!),
    // followed by MRT color outputs, followed by scratch.
    let max_loc_cap: u32 = if stage == GraphicsStage::Fragment { 8 } else { 7 };
    let max_out_loc: u32 = ptrs
        .values()
        .filter_map(|t| match *t {
            PtrTarget::OutLocation { location, .. } if location < max_loc_cap => Some(location),
            _ => None,
        })
        .max()
        .unwrap_or(0);
    let out_slots = (max_out_loc + 1).min(max_loc_cap) as u8;

    let fs_has_color_out = stage != GraphicsStage::Fragment
        || ptrs
            .values()
            .any(|t| matches!(*t, PtrTarget::OutLocation { .. }));
    let has_frag_depth = stage == GraphicsStage::Fragment
        && ptrs.values().any(|t| matches!(*t, PtrTarget::OutFragDepth));
    let (
        vertex_id_regid,
        pos_gpr,
        out_color_gpr,
        frag_coord_regid,
        face_regid,
        fs_frag_depth_regid,
        scratch_start_reg,
    ) = match stage {
        GraphicsStage::Vertex => {
            if vfd_layout.slots.is_empty() {
                // Backward-compatible zero-VBO layout: r0.x = VertexIndex, r1 = pos, r2.. = varyings
                (
                    regid(0, 0),
                    1u8,
                    2u8,
                    REGID_UNUSED,
                    REGID_UNUSED,
                    REGID_UNUSED,
                    (2u8 + out_slots) * 4,
                )
            } else {
                let vid = vfd_layout
                    .vertex_index_gpr
                    .map(|g| regid(g as u32, 0))
                    .unwrap_or(REGID_UNUSED);
                let pos = vfd_layout.next_free_gpr;
                let col = pos + 1;
                (
                    vid,
                    pos,
                    col,
                    REGID_UNUSED,
                    REGID_UNUSED,
                    REGID_UNUSED,
                    (col + out_slots) * 4,
                )
            }
        }
        GraphicsStage::Fragment => {
            // Sysvals MUST be packed at the front (r0..) so SP_PS_CNTL_1.SYSVAL_REGS_COUNT
            // covers the entire sysval prefix without crossing MRT output GPRs!
            let mut next_gpr = if has_fs_loc_inputs || !uses_frag_coord {
                1u8 // r0.xy = ij_persp_pixel (or reserved r0 when !uses_frag_coord)
            } else {
                0u8 // !has_fs_loc_inputs && uses_frag_coord -> FragCoord packs directly at r0.xyzw!
            };
            let fc_regid = if uses_frag_coord {
                let r = regid(next_gpr as u32, 0);
                next_gpr += 1;
                r
            } else {
                REGID_UNUSED
            };
            let face_r = REGID_UNUSED;
            let _ = uses_front_facing;
            let color_gpr = next_gpr;
            if fs_has_color_out {
                next_gpr += out_slots;
            }
            let z_regid = if has_frag_depth {
                let r = regid(next_gpr as u32, 0);
                next_gpr += 1;
                r
            } else {
                REGID_UNUSED
            };
            (REGID_UNUSED, 0u8, color_gpr, fc_regid, face_r, z_regid, next_gpr * 4)
        }
    };

    let mut ra = RegAlloc::new(scratch_start_reg, 192);
    let phi_scratch_reg = ra.alloc_scalar()?;
    let mut vals: HashMap<u32, Val> = HashMap::new();
    let (cfg, raw_phis, merge_labels) = prepare_cfg_and_phis(&func.blocks, &mut ra, &mut vals)?;

    let block_map: HashMap<u32, &crate::decoder::SpirvBlock> =
        func.blocks.iter().map(|b| (b.label_id, b)).collect();
    let entry_label = func.blocks.first().map(|b| b.label_id).unwrap_or(0);
    let rpo = cfg.compute_rpo(entry_label);

    // Count total FS input locations so we set `(ei)` only on the very last `bary.f`
    let mut fs_input_locs: BTreeMap<u32, u8> = BTreeMap::new();
    if stage == GraphicsStage::Fragment {
        for b in &func.blocks {
            for inst in &b.insts {
                if inst.opcode == OP_LOAD && inst.words.len() >= 3 {
                    if let Some(PtrTarget::InLocation { location, comps, .. }) = ptrs.get(&inst.words[2])
                    {
                        fs_input_locs
                            .entry(*location)
                            .and_modify(|c| *c = (*c).max(*comps))
                            .or_insert(*comps);
                    }
                }
            }
        }
    }
    let last_fs_input_loc = fs_input_locs.keys().next_back().copied();

    let mut cf = ControlFlowEmitter::new();
    let mut need_sy = false;
    let mut last_bary_pc: Option<usize> = None;
    let mut last_bary_blk: Option<usize> = None;
    let mut num_varyings_scalar = 0u32;
    let mut flat_interp_mask = 0u32;
    let mut max_const_dword = 0u32;
    // Maps loaded/combined image SSA id -> `(tex_binding, samp_binding)`
    let mut sampled_images: HashMap<u32, (u32, u32, u32, u32)> = HashMap::new();
    let mut private_vals: HashMap<u32, Val> = HashMap::new();
    let mut private_arrays: HashMap<u32, Vec<u32>> = HashMap::new();
    let reclaim_schedule = compute_reclaim_schedule(&rpo, &block_map, &raw_phis, &module, true);

    for (blk_idx, &label_id) in rpo.iter().enumerate() {
        let Some(block) = block_map.get(&label_id) else {
            continue;
        };
        let blk_start_pc = cf.code.len();
        cf.mark_label(label_id);

        if blk_idx == 0 && stage == GraphicsStage::Fragment && frag_coord_regid != REGID_UNUSED {
            // Adreno hardware (SP_REG_PROG_ID_2) preloads FragCoord.xy as 28.4 fixed-point u32
            // integers (pixel_coord * 16). Convert x,y to f32 and multiply by 1/16 (0.0625) in-place.
            // Verified against stock Adreno 825 (vulkan.adreno.so) capture & Mesa Turnip.
            let fc = frag_coord_regid as u8;
            let scale_r = ra.alloc_scalar()?;
            cf.emit_raw(cov_gpr(fc, DataType::F32, fc, DataType::U32, false, false));
            cf.emit_raw(cov_gpr(fc + 1, DataType::F32, fc + 1, DataType::U32, false, false));
            cf.emit_raw(mov_f32_imm(scale_r, 0.0625f32));
            emit_alu_nops(&mut cf);
            cf.emit_raw(cat2(Cat2Op::MulF, fc, MultiSrc::Gpr(fc), MultiSrc::Gpr(scale_r)));
            cf.emit_raw(cat2(Cat2Op::MulF, fc + 1, MultiSrc::Gpr(fc + 1), MultiSrc::Gpr(scale_r)));
            emit_alu_nops(&mut cf);
            ra.free_reg(scale_r);
        }

        for (inst_idx, inst) in block.insts.iter().enumerate() {
            let ops = &inst.words;
            match inst.opcode {
                OP_PHI | OP_SELECTION_MERGE | OP_LOOP_MERGE => {}
                124 /* OpBitcast */ | OP_COPY_OBJECT if ops.len() >= 3 => {
                    let v = materialize_val(ops[2], &module, &mut vals, &mut ra, &mut cf, &mut need_sy)?;
                    vals.insert(ops[1], v);
                }
                OP_VARIABLE if ops.len() >= 3 && ops[2] == SC_FUNCTION => {
                    let pointee = match module.types.get(&ops[0]) {
                        Some(SpirvType::Pointer { pointee, .. }) => *pointee,
                        _ => 0,
                    };
                    ptrs.insert(
                        ops[1],
                        PtrTarget::Private {
                            var_id: ops[1],
                            ty_id: pointee,
                            comp: None,
                        },
                    );
                    if ops.len() >= 4 {
                        if let Ok(init_v) = materialize_val(
                            ops[3],
                            &module,
                            &mut vals,
                            &mut ra,
                            &mut cf,
                            &mut need_sy,
                        ) {
                            emit_private_store(
                                ops[1],
                                pointee,
                                None,
                                &init_v,
                                &module,
                                &mut private_vals,
                                &mut ra,
                                &mut cf,
                                &mut need_sy,
                            )?;
                        }
                    }
                }
                OP_ACCESS_CHAIN | OP_IN_BOUNDS_ACCESS_CHAIN if ops.len() >= 4 => {
                    let res_id = ops[1];
                    let base_id = ops[2];
                    if let Some(PtrTarget::PushConstant { dword_offset, ty_id }) =
                        ptrs.get(&base_id).cloned()
                    {
                        let mut cur_off = dword_offset;
                        let mut cur_ty = ty_id;
                        for &idx_id in &ops[3..] {
                            let idx = resolve_const_u32(&module, idx_id).unwrap_or(0);
                            match module.types.get(&cur_ty).cloned() {
                                Some(SpirvType::Struct { members }) => {
                                    if let Some(mdec) = module.member_decorations.get(&(cur_ty, idx))
                                    {
                                        if let Some(byte_off) = mdec.offset {
                                            cur_off += byte_off / 4;
                                        }
                                    } else {
                                        cur_off += idx * 4;
                                    }
                                    if let Some(&mty) = members.get(idx as usize) {
                                        cur_ty = mty;
                                    }
                                }
                                Some(SpirvType::Matrix { col_type, .. }) => {
                                    cur_off += idx * 4;
                                    cur_ty = col_type;
                                }
                                Some(SpirvType::Array { elem, .. }) => {
                                    let stride = module
                                        .decorations
                                        .get(&cur_ty)
                                        .and_then(|d| d.array_stride)
                                        .unwrap_or(16)
                                        / 4;
                                    cur_off += idx * stride;
                                    cur_ty = elem;
                                }
                                Some(SpirvType::Vector { elem, .. }) => {
                                    cur_off += idx;
                                    cur_ty = elem;
                                }
                                _ => {}
                            }
                        }
                        ptrs.insert(
                            res_id,
                            PtrTarget::PushConstant {
                                dword_offset: cur_off,
                                ty_id: cur_ty,
                            },
                        );
                    } else if let Some(PtrTarget::UniformBuf {
                        set,
                        binding,
                        byte_offset,
                        ty_id,
                    }) = ptrs.get(&base_id).cloned()
                    {
                        let mut cur_off = byte_offset;
                        let mut cur_ty = ty_id;
                        for &idx_id in &ops[3..] {
                            let idx = resolve_const_u32(&module, idx_id).unwrap_or(0);
                            match module.types.get(&cur_ty).cloned() {
                                Some(SpirvType::Struct { members }) => {
                                    if let Some(mdec) = module.member_decorations.get(&(cur_ty, idx))
                                    {
                                        if let Some(bo) = mdec.offset {
                                            cur_off += bo;
                                        }
                                    } else {
                                        cur_off += idx * 16;
                                    }
                                    if let Some(&mty) = members.get(idx as usize) {
                                        cur_ty = mty;
                                    }
                                }
                                Some(SpirvType::Matrix { col_type, .. }) => {
                                    cur_off += idx * 16;
                                    cur_ty = col_type;
                                }
                                Some(SpirvType::Array { elem, .. }) => {
                                    let stride = module
                                        .decorations
                                        .get(&cur_ty)
                                        .and_then(|d| d.array_stride)
                                        .unwrap_or(16);
                                    cur_off += idx * stride;
                                    cur_ty = elem;
                                }
                                Some(SpirvType::Vector { elem, .. }) => {
                                    cur_off += idx * 4;
                                    cur_ty = elem;
                                }
                                _ => {}
                            }
                        }
                        ptrs.insert(
                            res_id,
                            PtrTarget::UniformBuf {
                                set,
                                binding,
                                byte_offset: cur_off,
                                ty_id: cur_ty,
                            },
                        );
                    } else if let Some(base_target) = ptrs.get(&base_id).cloned() {
                        match base_target {
                            PtrTarget::OutPosition { comp } => {
                                let res_is_scalar = matches!(
                                    module.types.get(&ops[0]),
                                    Some(SpirvType::Pointer { pointee, .. })
                                        if matches!(
                                            module.types.get(pointee),
                                            Some(SpirvType::Float { .. } | SpirvType::Int { .. })
                                        )
                                );
                                let idx0 = resolve_const_u32(&module, ops[3]).unwrap_or(0);
                                if ops.len() >= 5 {
                                    if idx0 == 0 {
                                        let c = resolve_const_u32(&module, ops[4]).unwrap_or(0) as u8;
                                        ptrs.insert(res_id, PtrTarget::OutPosition { comp: Some(c & 3) });
                                    } else {
                                        ptrs.insert(res_id, PtrTarget::Private { var_id: base_id, ty_id: ops[0], comp: None });
                                    }
                                } else if res_is_scalar && comp.is_none() {
                                    ptrs.insert(res_id, PtrTarget::OutPosition { comp: Some((idx0 as u8) & 3) });
                                } else if idx0 == 0 {
                                    ptrs.insert(res_id, PtrTarget::OutPosition { comp });
                                } else {
                                    ptrs.insert(res_id, PtrTarget::Private { var_id: base_id, ty_id: ops[0], comp: None });
                                }
                            }
                            PtrTarget::InLocation { location, comps, comp, flat } => {
                                let res_is_scalar = matches!(
                                    module.types.get(&ops[0]),
                                    Some(SpirvType::Pointer { pointee, .. })
                                        if matches!(
                                            module.types.get(pointee),
                                            Some(SpirvType::Float { .. } | SpirvType::Int { .. })
                                        )
                                );
                                let new_comp = if comp.is_none() && res_is_scalar && comps > 1 {
                                    let idx = resolve_const_u32(&module, *ops.last().unwrap_or(&0)).unwrap_or(0);
                                    Some((idx as u8) & 3)
                                } else {
                                    comp
                                };
                                ptrs.insert(res_id, PtrTarget::InLocation { location, comps, comp: new_comp, flat });
                            }
                            PtrTarget::OutLocation { location, comps, comp } => {
                                let res_is_scalar = matches!(
                                    module.types.get(&ops[0]),
                                    Some(SpirvType::Pointer { pointee, .. })
                                        if matches!(
                                            module.types.get(pointee),
                                            Some(SpirvType::Float { .. } | SpirvType::Int { .. })
                                        )
                                );
                                let new_comp = if comp.is_none() && res_is_scalar && comps > 1 {
                                    let idx = resolve_const_u32(&module, *ops.last().unwrap_or(&0)).unwrap_or(0);
                                    Some((idx as u8) & 3)
                                } else {
                                    comp
                                };
                                ptrs.insert(res_id, PtrTarget::OutLocation { location, comps, comp: new_comp });
                            }
                            PtrTarget::BuiltIn { builtin, .. } => {
                                let comp = resolve_const_u32(&module, ops[3]).unwrap_or(0);
                                ptrs.insert(res_id, PtrTarget::BuiltIn { builtin, comp: Some(comp) });
                            }
                            PtrTarget::SampledImage { set, binding } => {
                                let idx = resolve_const_u32(&module, ops[3]).unwrap_or(0);
                                ptrs.insert(res_id, PtrTarget::SampledImage { set, binding: binding + idx });
                            }
                            PtrTarget::Private { var_id, ty_id, comp } => {
                                if private_arrays.contains_key(&var_id) {
                                    let const_idx = resolve_const_u32(&module, ops[3]);
                                    let idx_reg = if const_idx.is_none() {
                                        let iv = materialize_val(ops[3], &module, &mut vals, &mut ra, &mut cf, &mut need_sy)?;
                                        iv.as_scalar()?
                                    } else {
                                        0
                                    };
                                    ptrs.insert(res_id, PtrTarget::PrivateArrayElem { var_id, const_idx, idx_reg });
                                } else {
                                    let new_comp = if comp.is_none()
                                        && matches!(module.types.get(&ty_id), Some(SpirvType::Vector { .. }))
                                        && ops.len() >= 4
                                    {
                                        resolve_const_u32(&module, ops[3])
                                    } else {
                                        comp
                                    };
                                    ptrs.insert(res_id, PtrTarget::Private { var_id, ty_id, comp: new_comp });
                                }
                            }
                            PtrTarget::FunctionLocal { regs } => {
                                if let Some(c) = resolve_const_u32(&module, ops[3]) {
                                    let idx = (c as usize).min(regs.len().saturating_sub(1));
                                    ptrs.insert(
                                        res_id,
                                        PtrTarget::FunctionLocal { regs: vec![regs[idx]] },
                                    );
                                } else {
                                    ptrs.insert(res_id, PtrTarget::FunctionLocal { regs });
                                }
                            }
                            _ => {}
                        }
                    }
                }
                OP_LOAD if ops.len() >= 3 => {
                    let res_id = ops[1];
                    let ptr_id = ops[2];
                    if let Some(target) = ptrs.get(&ptr_id).cloned() {
                        match target {
                            PtrTarget::InVertexIndex => {
                                vals.insert(res_id, Val::Scalar(vertex_id_regid as u8));
                            }
                            PtrTarget::InInstanceIndex => {
                                let g = vfd_layout.instance_index_gpr.unwrap_or(0);
                                vals.insert(res_id, Val::Scalar(regid(g as u32, 0) as u8));
                            }
                            PtrTarget::InLocation { location, comps, comp, flat } => {
                                if stage == GraphicsStage::Vertex {
                                    let gpr = *vfd_loc_to_gpr.get(&location).unwrap_or(&0);
                                    let base = regid(gpr as u32, 0) as u8;
                                    if let Some(c) = comp {
                                        vals.insert(res_id, Val::Scalar(base + c));
                                    } else if comps == 1 {
                                        vals.insert(res_id, Val::Scalar(base));
                                    } else {
                                        vals.insert(
                                            res_id,
                                            Val::Vec((0..comps).map(|c| base + c).collect()),
                                        );
                                    }
                                } else if flat {
                                    // Flat varying: load raw un-interpolated bits via `ldlv` (cat6)
                                    let base_loc = (location * 4) as u16;
                                    if let Some(c) = comp {
                                        let dst = ra.alloc_scalar()?;
                                        emit_instr_sync(
                                            &mut cf,
                                            &mut need_sy,
                                            ldlv(dst, base_loc + c as u16, 1),
                                        );
                                        need_sy = true;
                                        let sidx = location * 4 + c as u32;
                                        if sidx < 32 {
                                            flat_interp_mask |= 1u32 << sidx;
                                        }
                                        num_varyings_scalar = num_varyings_scalar.max(sidx + 1);
                                        vals.insert(res_id, Val::Scalar(dst));
                                    } else {
                                        let dst = ra.alloc_vec(comps as usize)?;
                                        for c in 0..(comps as u16) {
                                            emit_instr_sync(
                                                &mut cf,
                                                &mut need_sy,
                                                ldlv(dst[c as usize], base_loc + c, 1),
                                            );
                                            let sidx = location * 4 + c as u32;
                                            if sidx < 32 {
                                                flat_interp_mask |= 1u32 << sidx;
                                            }
                                        }
                                        need_sy = true;
                                        num_varyings_scalar =
                                            num_varyings_scalar.max(location * 4 + comps as u32);
                                        if comps == 1 {
                                            vals.insert(res_id, Val::Scalar(dst[0]));
                                        } else {
                                            vals.insert(res_id, Val::Vec(dst));
                                        }
                                    }
                                } else {
                                    // Fragment varying interpolation via `bary.f`
                                    let base_loc = (location * 4) as u16;
                                    if let Some(c) = comp {
                                        let dst = ra.alloc_scalar()?;
                                        emit_instr_sync(
                                            &mut cf,
                                            &mut need_sy,
                                            bary_f(dst, base_loc + c as u16, 0, 0, false, false),
                                        );
                                        last_bary_pc = Some(cf.code.len() - 1);
                                        last_bary_blk = Some(blk_idx);
                                        emit_alu_nops(&mut cf);
                                        num_varyings_scalar =
                                            num_varyings_scalar.max(location * 4 + c as u32 + 1);
                                        vals.insert(res_id, Val::Scalar(dst));
                                    } else {
                                        let dst = ra.alloc_vec(comps as usize)?;
                                        for c in 0..(comps as u16) {
                                            emit_instr_sync(
                                                &mut cf,
                                                &mut need_sy,
                                                bary_f(dst[c as usize], base_loc + c, 0, 0, false, false),
                                            );
                                            last_bary_pc = Some(cf.code.len() - 1);
                                            last_bary_blk = Some(blk_idx);
                                        }
                                        emit_alu_nops(&mut cf);
                                        num_varyings_scalar =
                                            num_varyings_scalar.max(location * 4 + comps as u32);
                                        if comps == 1 {
                                            vals.insert(res_id, Val::Scalar(dst[0]));
                                        } else {
                                            vals.insert(res_id, Val::Vec(dst));
                                        }
                                    }
                                }
                            }
                            PtrTarget::PushConstant { dword_offset, ty_id } => {
                                match module.types.get(&ty_id) {
                                    Some(SpirvType::Matrix { cols: 4, .. }) => {
                                        let mut mat = [[0u8; 4]; 4];
                                        for col in 0..4u32 {
                                            let cregs = ra.alloc_vec4()?;
                                            for row in 0..4u32 {
                                                let ci = (dword_offset + col * 4 + row) as u16;
                                                max_const_dword = max_const_dword.max(ci as u32);
                                                emit_instr_sync(
                                                    &mut cf,
                                                    &mut need_sy,
                                                    mov_f32_const(cregs[row as usize], ci),
                                                );
                                            }
                                            mat[col as usize] = cregs;
                                        }
                                        emit_alu_nops(&mut cf);
                                        vals.insert(res_id, Val::Mat4(mat));
                                    }
                                    Some(SpirvType::Vector { count, .. }) => {
                                        let cnt = (*count).clamp(1, 4) as usize;
                                        let regs = ra.alloc_vec(cnt)?;
                                        for c in 0..cnt {
                                            let ci = (dword_offset + c as u32) as u16;
                                            max_const_dword = max_const_dword.max(ci as u32);
                                            emit_instr_sync(
                                                &mut cf,
                                                &mut need_sy,
                                                mov_f32_const(regs[c], ci),
                                            );
                                        }
                                        emit_alu_nops(&mut cf);
                                        vals.insert(res_id, Val::Vec(regs));
                                    }
                                    _ => {
                                        let r = ra.alloc_scalar()?;
                                        let ci = dword_offset as u16;
                                        max_const_dword = max_const_dword.max(ci as u32);
                                        emit_instr_sync(&mut cf, &mut need_sy, mov_u32_const(r, ci));
                                        emit_alu_nops(&mut cf);
                                        vals.insert(res_id, Val::Scalar(r));
                                    }
                                }
                            }
                            PtrTarget::UniformBuf {
                                set,
                                binding,
                                byte_offset,
                                ty_id,
                            } => {
                                let slot = (set & 3) * 8 + (binding & 7);
                                let lo_ci = (GFX_UBO_CONST_BASE_DWORD + slot * 2) as u16;
                                let hi_ci = lo_ci + 1;
                                max_const_dword = max_const_dword.max(hi_ci as u32);
                                let addr_pair = alloc_contig_or_defrag(2, phi_scratch_reg, blk_idx == 0, &module, &mut vals, &mut private_vals, &mut ptrs, &mut ra, &mut cf, &mut need_sy)?;
                                emit_instr_sync(&mut cf, &mut need_sy, mov_u32_const(addr_pair[0], lo_ci));
                                emit_instr_sync(&mut cf, &mut need_sy, mov_u32_const(addr_pair[1], hi_ci));
                                // If byte_offset + max_span exceeds signed 13-bit ldg imm_off (4095), fold into addr_pair[0]
                                let base_imm_off: u32 = if byte_offset >= 4000 {
                                    let off_r = ra.alloc_scalar()?;
                                    cf.emit_raw(mov_u32_imm(off_r, byte_offset));
                                    emit_alu_nops(&mut cf);
                                    cf.emit_raw(cat2(
                                        Cat2Op::AddU,
                                        addr_pair[0],
                                        MultiSrc::Gpr(addr_pair[0]),
                                        MultiSrc::Gpr(off_r),
                                    ));
                                    ra.free_reg(off_r);
                                    0
                                } else {
                                    byte_offset
                                };
                                // ALU -> cat6 (ldg) requires 6 cycles on Adreno (Mesa ir3_delay.c)
                                cf.emit_raw(nop_rpt(5));
                                match module.types.get(&ty_id) {
                                    Some(SpirvType::Matrix { cols: 4, .. }) => {
                                        let mut mat = [[0u8; 4]; 4];
                                        for col in 0..4u32 {
                                            let cregs = ra.alloc_vec4()?;
                                            for row in 0..4u32 {
                                                let off = (base_imm_off + col * 16 + row * 4) as i16;
                                                cf.emit_raw(ldg_u32(cregs[row as usize], addr_pair[0], off, 1));
                                            }
                                            mat[col as usize] = cregs;
                                        }
                                        need_sy = true;
                                        vals.insert(res_id, Val::Mat4(mat));
                                    }
                                    Some(SpirvType::Vector { count, .. }) => {
                                        let cnt = (*count).clamp(1, 4) as usize;
                                        let regs = ra.alloc_vec(cnt)?;
                                        for c in 0..cnt {
                                            let off = (base_imm_off + (c as u32) * 4) as i16;
                                            cf.emit_raw(ldg_u32(regs[c], addr_pair[0], off, 1));
                                        }
                                        need_sy = true;
                                        vals.insert(res_id, Val::Vec(regs));
                                    }
                                    _ => {
                                        let r = ra.alloc_scalar()?;
                                        cf.emit_raw(ldg_u32(r, addr_pair[0], base_imm_off as i16, 1));
                                        need_sy = true;
                                        vals.insert(res_id, Val::Scalar(r));
                                    }
                                }
                                ra.free_reg(addr_pair[0]);
                                ra.free_reg(addr_pair[1]);
                            }
                            PtrTarget::OutPosition { comp } => {
                                let base = regid(pos_gpr as u32, 0) as u8;
                                if let Some(c) = comp {
                                    let r = ra.alloc_scalar()?;
                                    emit_instr_sync(&mut cf, &mut need_sy, mov_f32_gpr(r, base + (c & 3)));
                                    emit_alu_nops(&mut cf);
                                    vals.insert(res_id, Val::Scalar(r));
                                } else {
                                    let regs = ra.alloc_vec(4)?;
                                    for c in 0..4usize {
                                        emit_instr_sync(&mut cf, &mut need_sy, mov_f32_gpr(regs[c], base + c as u8));
                                    }
                                    emit_alu_nops(&mut cf);
                                    vals.insert(res_id, Val::Vec(regs));
                                }
                            }
                            PtrTarget::OutLocation { location, comps, comp } => {
                                let slot = location.min(6) as u8;
                                let base = regid((out_color_gpr + slot) as u32, 0) as u8;
                                if let Some(c) = comp {
                                    let r = ra.alloc_scalar()?;
                                    emit_instr_sync(&mut cf, &mut need_sy, mov_f32_gpr(r, base + (c & 3)));
                                    emit_alu_nops(&mut cf);
                                    vals.insert(res_id, Val::Scalar(r));
                                } else {
                                    let cnt = (comps as usize).clamp(1, 4);
                                    let regs = ra.alloc_vec(cnt)?;
                                    for c in 0..cnt {
                                        emit_instr_sync(&mut cf, &mut need_sy, mov_f32_gpr(regs[c], base + c as u8));
                                    }
                                    emit_alu_nops(&mut cf);
                                    if cnt == 1 {
                                        vals.insert(res_id, Val::Scalar(regs[0]));
                                    } else {
                                        vals.insert(res_id, Val::Vec(regs));
                                    }
                                }
                            }
                            PtrTarget::SampledImage { set, binding } => {
                                sampled_images.insert(res_id, (set, binding, set, binding));
                            }
                            PtrTarget::FunctionLocal { regs } => {
                                if regs.len() == 1 {
                                    vals.insert(res_id, Val::Scalar(regs[0]));
                                } else {
                                    vals.insert(res_id, Val::Vec(regs));
                                }
                            }
                            PtrTarget::Private { var_id, comp, .. } => {
                                let lv = emit_private_load(
                                    var_id,
                                    comp,
                                    ops[0],
                                    &module,
                                    &private_vals,
                                    &mut ra,
                                    &mut cf,
                                    &mut need_sy,
                                )?;
                                vals.insert(res_id, lv);
                            }
                            PtrTarget::PrivateArrayElem { var_id, const_idx, idx_reg } => {
                                if let Some(elems) = private_arrays.get(&var_id).cloned() {
                                    if elems.is_empty() {
                                        let zv = alloc_zero_val(ops[0], &module, &mut ra, &mut cf, &mut need_sy)?;
                                        vals.insert(res_id, zv);
                                    } else if let Some(k) = const_idx {
                                        let eid = elems[(k as usize).min(elems.len() - 1)];
                                        let ev = materialize_val(eid, &module, &mut vals, &mut ra, &mut cf, &mut need_sy)?;
                                        vals.insert(res_id, ev);
                                    } else {
                                        let idx_r = idx_reg;
                                        let first_v = materialize_val(elems[0], &module, &mut vals, &mut ra, &mut cf, &mut need_sy)?;
                                        let first_regs = first_v.as_vec();
                                        let mut acc: Vec<u8> = Vec::with_capacity(first_regs.len());
                                        for &fr in &first_regs {
                                            let r = ra.alloc_scalar()?;
                                            emit_instr_sync(&mut cf, &mut need_sy, mov_u32_gpr(r, fr));
                                            acc.push(r);
                                        }
                                        emit_alu_nops(&mut cf);
                                        let imm_r = ra.alloc_scalar()?;
                                        let cond_r = ra.alloc_scalar()?;
                                        for (i, &eid) in elems.iter().enumerate().skip(1) {
                                            let ev = materialize_val(eid, &module, &mut vals, &mut ra, &mut cf, &mut need_sy)?;
                                            let ev_regs = ev.as_vec();
                                            emit_instr_sync(&mut cf, &mut need_sy, mov_u32_imm(imm_r, i as u32));
                                            emit_alu_nops(&mut cf);
                                            emit_instr_sync(&mut cf, &mut need_sy, cmps_u(CmpCond::Eq, cond_r, MultiSrc::Gpr(idx_r), MultiSrc::Gpr(imm_r)));
                                            emit_alu_nops(&mut cf);
                                            for c in 0..acc.len() {
                                                let er = ev_regs[c.min(ev_regs.len() - 1)];
                                                emit_instr_sync(&mut cf, &mut need_sy, sel_b32(acc[c], Cat3Src::Gpr(er), cond_r, Cat3Src::Gpr(acc[c])));
                                            }
                                            emit_alu_nops(&mut cf);
                                        }
                                        ra.free_reg(cond_r);
                                        ra.free_reg(imm_r);
                                        vals.insert(res_id, if acc.len() == 1 { Val::Scalar(acc[0]) } else { Val::Vec(acc) });
                                    }
                                } else {
                                    let zv = alloc_zero_val(ops[0], &module, &mut ra, &mut cf, &mut need_sy)?;
                                    vals.insert(res_id, zv);
                                }
                            }
                            PtrTarget::BuiltIn { builtin, comp } => {
                                if builtin == BUILTIN_FRAG_COORD && frag_coord_regid != REGID_UNUSED {
                                    let base = frag_coord_regid as u8;
                                    if let Some(c) = comp {
                                        vals.insert(res_id, Val::Scalar(base + ((c as u8) & 3)));
                                    } else {
                                        vals.insert(
                                            res_id,
                                            Val::Vec(vec![base, base + 1, base + 2, base + 3]),
                                        );
                                    }
                                } else if builtin == BUILTIN_FRONT_FACING {
                                    // Return constant `true` (1) safely until half-reg FACEREGID is wired.
                                    let r = ra.alloc_scalar()?;
                                    emit_instr_sync(&mut cf, &mut need_sy, mov_u32_imm(r, 1));
                                    emit_alu_nops(&mut cf);
                                    vals.insert(res_id, Val::Scalar(r));
                                } else {
                                    let zv = alloc_zero_val(ops[0], &module, &mut ra, &mut cf, &mut need_sy)?;
                                    vals.insert(res_id, zv);
                                }
                            }
                            _ => {
                                let zv = alloc_zero_val(ops[0], &module, &mut ra, &mut cf, &mut need_sy)?;
                                vals.insert(res_id, zv);
                            }
                        }
                    } else {
                        let zv = alloc_zero_val(ops[0], &module, &mut ra, &mut cf, &mut need_sy)?;
                        vals.insert(res_id, zv);
                    }
                }
                OP_SAMPLED_IMAGE if ops.len() >= 4 => {
                    let res_id = ops[1];
                    let (img_s, img_b) = sampled_images.get(&ops[2]).map(|&(ts, tb, _, _)| (ts, tb)).unwrap_or((0, 0));
                    let (samp_s, samp_b) = sampled_images.get(&ops[3]).map(|&(_, _, ss, sb)| (ss, sb)).unwrap_or((img_s, img_b));
                    sampled_images.insert(res_id, (img_s, img_b, samp_s, samp_b));
                }
                100 /* OpImage */ if ops.len() >= 3 => {
                    if let Some(&info) = sampled_images.get(&ops[2]) {
                        sampled_images.insert(ops[1], info);
                    }
                }
                OP_IMAGE_SAMPLE_IMPLICIT_LOD | OP_IMAGE_SAMPLE_EXPLICIT_LOD if ops.len() >= 4 => {
                    let res_id = ops[1];
                    let (tex_s, tex_b, _samp_s, samp_b) = sampled_images.get(&ops[2]).copied().unwrap_or((0, 0, 0, 0));
                    let coord = materialize_val(ops[3], &module, &mut vals, &mut ra, &mut cf, &mut need_sy)?
                        .as_vec();
                    let uv = alloc_contig_or_defrag(2, phi_scratch_reg, blk_idx == 0, &module, &mut vals, &mut private_vals, &mut ptrs, &mut ra, &mut cf, &mut need_sy)?;
                    let u_src = *coord.first().unwrap_or(&0);
                    let v_src = *coord.get(1).unwrap_or(&u_src);
                    emit_instr_sync(&mut cf, &mut need_sy, mov_f32_gpr(uv[0], u_src));
                    emit_instr_sync(&mut cf, &mut need_sy, mov_f32_gpr(uv[1], v_src));
                    let dst = ra.alloc_vec4_contig()?;
                    let desc = Cat5Desc {
                        base: (tex_s & 3) as u8,
                        tex_idx: (tex_b & 0x7) as u8,
                        samp_idx: (8 + (samp_b & 0x7)) as u8,
                        wrmask: 0xf,
                        dim: TexDim::D2,
                        ty: TexType::F32,
                        shadow: false,
                        offset: false,
                        proj: false,
                        s2en: false,
                        full_src1: true,
                    };
                    if inst.opcode == OP_IMAGE_SAMPLE_EXPLICIT_LOD && ops.len() >= 6 {
                        let lod_r = materialize_val(ops[5], &module, &mut vals, &mut ra, &mut cf, &mut need_sy)?
                            .as_scalar()?;
                        if need_sy {
                            cf.emit_raw(with_sy(nop()));
                            need_sy = false;
                        }
                        // ALU -> cat5 requires 6 cycles (Mesa ir3_delay.c:64)
                        cf.emit_raw(nop_rpt(5));
                        cf.emit_raw(saml_bindless(dst[0], uv[0], lod_r, desc));
                    } else if inst.opcode == OP_IMAGE_SAMPLE_IMPLICIT_LOD && ops.len() >= 6 && (ops[4] & 0x1) != 0 {
                        let bias_r = materialize_val(ops[5], &module, &mut vals, &mut ra, &mut cf, &mut need_sy)?
                            .as_scalar()?;
                        if need_sy {
                            cf.emit_raw(with_sy(nop()));
                            need_sy = false;
                        }
                        cf.emit_raw(nop_rpt(5));
                        cf.emit_raw(samb_bindless(dst[0], uv[0], bias_r, desc));
                    } else {
                        if need_sy {
                            cf.emit_raw(with_sy(nop()));
                            need_sy = false;
                        }
                        cf.emit_raw(nop_rpt(5));
                        cf.emit_raw(sam_bindless(dst[0], uv[0], desc));
                    }
                    need_sy = true;
                    for &ur in &uv {
                        ra.free_reg(ur);
                    }
                    vals.insert(res_id, Val::Vec(dst.to_vec()));
                }
                OP_IMAGE_SAMPLE_DREF_IMPLICIT_LOD | OP_IMAGE_SAMPLE_DREF_EXPLICIT_LOD
                    if ops.len() >= 5 =>
                {
                    let res_id = ops[1];
                    let (tex_s, tex_b, _samp_s, samp_b) = sampled_images.get(&ops[2]).copied().unwrap_or((0, 0, 0, 0));
                    let coord = materialize_val(ops[3], &module, &mut vals, &mut ra, &mut cf, &mut need_sy)?
                        .as_vec();
                    let dref_r = materialize_val(ops[4], &module, &mut vals, &mut ra, &mut cf, &mut need_sy)?
                        .as_scalar()?;
                    let uv = alloc_contig_or_defrag(2, phi_scratch_reg, blk_idx == 0, &module, &mut vals, &mut private_vals, &mut ptrs, &mut ra, &mut cf, &mut need_sy)?;
                    let u_src = *coord.first().unwrap_or(&0);
                    let v_src = *coord.get(1).unwrap_or(&u_src);
                    emit_instr_sync(&mut cf, &mut need_sy, mov_f32_gpr(uv[0], u_src));
                    emit_instr_sync(&mut cf, &mut need_sy, mov_f32_gpr(uv[1], v_src));
                    let dst = ra.alloc_vec4_contig()?;
                    let desc = Cat5Desc {
                        base: (tex_s & 3) as u8,
                        tex_idx: (tex_b & 0x7) as u8,
                        samp_idx: (8 + (samp_b & 0x7)) as u8,
                        wrmask: 0xf,
                        dim: TexDim::D2,
                        ty: TexType::F32,
                        shadow: false,
                        offset: false,
                        proj: false,
                        s2en: false,
                        full_src1: true,
                    };
                    if inst.opcode == OP_IMAGE_SAMPLE_DREF_EXPLICIT_LOD && ops.len() >= 7 {
                        let lod_r = materialize_val(ops[6], &module, &mut vals, &mut ra, &mut cf, &mut need_sy)?
                            .as_scalar()?;
                        if need_sy {
                            cf.emit_raw(with_sy(nop()));
                            need_sy = false;
                        }
                        cf.emit_raw(nop_rpt(5));
                        cf.emit_raw(saml_bindless(dst[0], uv[0], lod_r, desc));
                    } else {
                        if need_sy {
                            cf.emit_raw(with_sy(nop()));
                            need_sy = false;
                        }
                        cf.emit_raw(nop_rpt(5));
                        cf.emit_raw(sam_bindless(dst[0], uv[0], desc));
                    }
                    need_sy = true;
                    for &ur in &uv {
                        ra.free_reg(ur);
                    }
                    let cmp_r = ra.alloc_scalar()?;
                    let one_r = ra.alloc_scalar()?;
                    let zero_r = ra.alloc_scalar()?;
                    let out_r = ra.alloc_scalar()?;
                    emit_instr_sync(
                        &mut cf,
                        &mut need_sy,
                        cat2_full(
                            Cat2ExtOp::CmpsF,
                            cmp_r,
                            false,
                            false,
                            false,
                            Some(CmpCond::Le),
                            MultiSrc::Gpr(dref_r),
                            SrcMod::None,
                            MultiSrc::Gpr(dst[0]),
                            SrcMod::None,
                        ),
                    );
                    emit_instr_sync(&mut cf, &mut need_sy, mov_f32_imm(one_r, 1.0));
                    emit_instr_sync(&mut cf, &mut need_sy, mov_f32_imm(zero_r, 0.0));
                    emit_alu_nops(&mut cf);
                    emit_instr_sync(
                        &mut cf,
                        &mut need_sy,
                        sel_b32(out_r, Cat3Src::Gpr(one_r), cmp_r, Cat3Src::Gpr(zero_r)),
                    );
                    emit_alu_nops(&mut cf);
                    for &dr in &dst {
                        ra.free_reg(dr);
                    }
                    ra.free_reg(cmp_r);
                    ra.free_reg(one_r);
                    ra.free_reg(zero_r);
                    vals.insert(res_id, Val::Scalar(out_r));
                }
                OP_STORE if ops.len() >= 2 => {
                    let ptr_id = ops[0];
                    let obj_id = ops[1];
                    if let Some(target) = ptrs.get(&ptr_id).cloned() {
                        if let PtrTarget::Private { var_id, ty_id, .. } = target {
                            if matches!(module.types.get(&ty_id), Some(SpirvType::Array { .. })) {
                                if let Some(SpirvConst::Composite(elems)) = module.consts.get(&obj_id) {
                                    private_arrays.insert(var_id, elems.clone());
                                    continue;
                                }
                            }
                        }
                        let v =
                            materialize_val(obj_id, &module, &mut vals, &mut ra, &mut cf, &mut need_sy)?;
                        match target {
                            PtrTarget::OutPosition { comp } => {
                                let base = regid(pos_gpr as u32, 0) as u8;
                                if let Some(c) = comp {
                                    let s = *v.as_vec().first().unwrap_or(&0);
                                    let dst_r = base + (c & 3);
                                    if s != dst_r {
                                        emit_instr_sync(&mut cf, &mut need_sy, mov_f32_gpr(dst_r, s));
                                    }
                                } else {
                                    let src = v.as_vec4();
                                    for c in 0..4u8 {
                                        if src[c as usize] != base + c {
                                            emit_instr_sync(
                                                &mut cf,
                                                &mut need_sy,
                                                mov_f32_gpr(base + c, src[c as usize]),
                                            );
                                        }
                                    }
                                }
                                emit_alu_nops(&mut cf);
                            }
                            PtrTarget::OutFragDepth => {
                                if fs_frag_depth_regid != REGID_UNUSED {
                                    let dst_r = (fs_frag_depth_regid >> 2) as u8;
                                    let s = *v.as_vec().first().unwrap_or(&0);
                                    if s != dst_r {
                                        emit_instr_sync(
                                            &mut cf,
                                            &mut need_sy,
                                            mov_f32_gpr(dst_r, s),
                                        );
                                        emit_alu_nops(&mut cf);
                                    }
                                }
                            }
                            PtrTarget::OutLocation { location, comps, comp } => {
                                if stage == GraphicsStage::Vertex {
                                    if location < 7 {
                                        num_varyings_scalar =
                                            num_varyings_scalar.max(location * 4 + comps.max(4) as u32);
                                        let base = regid((out_color_gpr + location as u8) as u32, 0) as u8;
                                        if let Some(c) = comp {
                                            let s = *v.as_vec().first().unwrap_or(&0);
                                            let dst_r = base + (c & 3);
                                            if s != dst_r {
                                                emit_instr_sync(&mut cf, &mut need_sy, mov_f32_gpr(dst_r, s));
                                            }
                                        } else {
                                            let src = v.as_vec4();
                                            for c in 0..4u8 {
                                                if src[c as usize] != base + c {
                                                    emit_instr_sync(
                                                        &mut cf,
                                                        &mut need_sy,
                                                        mov_f32_gpr(base + c, src[c as usize]),
                                                    );
                                                }
                                            }
                                        }
                                        emit_alu_nops(&mut cf);
                                    }
                                } else if location < 8 {
                                    let base = regid((out_color_gpr + location as u8) as u32, 0) as u8;
                                    if let Some(c) = comp {
                                        let s = *v.as_vec().first().unwrap_or(&0);
                                        let dst_r = base + (c & 3);
                                        if s != dst_r {
                                            emit_instr_sync(&mut cf, &mut need_sy, mov_f32_gpr(dst_r, s));
                                        }
                                    } else {
                                        let src = v.as_vec4();
                                        for c in 0..4u8 {
                                            if src[c as usize] != base + c {
                                                emit_instr_sync(
                                                    &mut cf,
                                                    &mut need_sy,
                                                    mov_f32_gpr(base + c, src[c as usize]),
                                                );
                                            }
                                        }
                                    }
                                    emit_alu_nops(&mut cf);
                                }
                            }
                            PtrTarget::FunctionLocal { regs } => {
                                let sv = v.as_vec();
                                for (i, &dst_r) in regs.iter().enumerate() {
                                    let src_r = sv[i.min(sv.len() - 1)];
                                    if dst_r != src_r {
                                        emit_instr_sync(
                                            &mut cf,
                                            &mut need_sy,
                                            mov_u32_gpr(dst_r, src_r),
                                        );
                                    }
                                }
                                emit_alu_nops(&mut cf);
                            }
                            PtrTarget::Private { var_id, ty_id, comp } => {
                                emit_private_store(
                                    var_id,
                                    ty_id,
                                    comp,
                                    &v,
                                    &module,
                                    &mut private_vals,
                                    &mut ra,
                                    &mut cf,
                                    &mut need_sy,
                                )?;
                            }
                            _ => {}
                        }
                    }
                }
                OP_COMPOSITE_CONSTRUCT if ops.len() >= 3 => {
                    let res_id = ops[1];
                    let mut regs = Vec::new();
                    for &elem_id in &ops[2..] {
                        let ev = materialize_val(
                            elem_id,
                            &module,
                            &mut vals,
                            &mut ra,
                            &mut cf,
                            &mut need_sy,
                        )?;
                        regs.extend(ev.as_vec());
                    }
                    if regs.is_empty() {
                        regs.push(ra.alloc_scalar()?);
                    } else if regs.len() > 4 {
                        regs.truncate(4);
                    }
                    vals.insert(res_id, Val::Vec(regs));
                }
                OP_COMPOSITE_EXTRACT if ops.len() >= 4 => {
                    let res_id = ops[1];
                    let comp = ops[3] as usize;
                    let v = materialize_val(
                        ops[2],
                        &module,
                        &mut vals,
                        &mut ra,
                        &mut cf,
                        &mut need_sy,
                    )?;
                    match v {
                        Val::Mat4(cols) => {
                            let c0 = comp.min(3);
                            if ops.len() >= 5 {
                                let c1 = (ops[4] as usize).min(3);
                                vals.insert(res_id, Val::Scalar(cols[c0][c1]));
                            } else {
                                vals.insert(res_id, Val::Vec(cols[c0].to_vec()));
                            }
                        }
                        _ => {
                            let vv = v.as_vec();
                            let r = *vv.get(comp).unwrap_or(&vv[0]);
                            vals.insert(res_id, Val::Scalar(r));
                        }
                    }
                }
                OP_COMPOSITE_INSERT if ops.len() >= 5 => {
                    let res_id = ops[1];
                    let elem_v = materialize_val(ops[2], &module, &mut vals, &mut ra, &mut cf, &mut need_sy)?;
                    let comp_v = materialize_val(ops[3], &module, &mut vals, &mut ra, &mut cf, &mut need_sy)?;
                    let idx = ops[4] as usize;
                    let mut vv = comp_v.as_vec();
                    if idx < vv.len() {
                        if let Ok(er) = elem_v.as_scalar() {
                            vv[idx] = er;
                        }
                    }
                    vals.insert(res_id, Val::Vec(vv));
                }
                OP_VECTOR_SHUFFLE if ops.len() >= 5 => {
                    let res_id = ops[1];
                    let v1 = materialize_val(ops[2], &module, &mut vals, &mut ra, &mut cf, &mut need_sy)?
                        .as_vec();
                    let v2 = materialize_val(ops[3], &module, &mut vals, &mut ra, &mut cf, &mut need_sy)?
                        .as_vec();
                    let mut combined = v1;
                    combined.extend(v2);
                    let idxs = &ops[4..];
                    let cnt = idxs.len().clamp(1, 4);
                    let mut dst = Vec::with_capacity(cnt);
                    for &cidx in idxs.iter().take(cnt) {
                        let src = *combined.get(cidx as usize).unwrap_or(&combined[0]);
                        dst.push(src);
                    }
                    vals.insert(res_id, Val::Vec(dst));
                }
                OP_MATRIX_TIMES_VECTOR if ops.len() >= 4 => {
                    let res_id = ops[1];
                    let m = materialize_val(ops[2], &module, &mut vals, &mut ra, &mut cf, &mut need_sy)?;
                    let v = materialize_val(ops[3], &module, &mut vals, &mut ra, &mut cf, &mut need_sy)?
                        .as_vec4();
                    let Val::Mat4(cols) = m else {
                        return Err("OpMatrixTimesVector requires mat4 operand".into());
                    };
                    let dst = ra.alloc_vec4()?;
                    let scratch_base = ra.highest_live();
                    let mut alu = AluLowerer::new(scratch_base, ra.limit);
                    ra.max_reg_used = ra.max_reg_used.max(scratch_base.saturating_add(8).min(ra.limit));
                    alu.mat4_mul_vec4(dst, cols, v);
                    alu.flush_ss();
                    for ins in alu.code {
                        emit_instr_sync(&mut cf, &mut need_sy, ins);
                        if (ins >> 61) != 0 {
                            cf.emit_raw(nop_rpt(2));
                        }
                    }
                    vals.insert(res_id, Val::Vec(dst.to_vec()));
                }
                OP_VECTOR_TIMES_SCALAR if ops.len() >= 4 => {
                    let res_id = ops[1];
                    let vv = materialize_val(ops[2], &module, &mut vals, &mut ra, &mut cf, &mut need_sy)?
                        .as_vec();
                    let s = materialize_val(ops[3], &module, &mut vals, &mut ra, &mut cf, &mut need_sy)?
                        .as_scalar()?;
                    let dst = ra.alloc_vec(vv.len())?;
                    for i in 0..vv.len() {
                        emit_instr_sync(
                            &mut cf,
                            &mut need_sy,
                            cat2(Cat2Op::MulF, dst[i], MultiSrc::Gpr(vv[i]), MultiSrc::Gpr(s)),
                        );
                    }
                    emit_alu_nops(&mut cf);
                    vals.insert(res_id, Val::Vec(dst));
                }
                OP_DOT if ops.len() >= 4 => {
                    let res_id = ops[1];
                    let a_val = materialize_val(ops[2], &module, &mut vals, &mut ra, &mut cf, &mut need_sy)?;
                    let b_val = materialize_val(ops[3], &module, &mut vals, &mut ra, &mut cf, &mut need_sy)?;
                    let alen = a_val.as_vec().len();
                    let av = a_val.as_vec4();
                    let bv = b_val.as_vec4();
                    let dst = ra.alloc_scalar()?;
                    let scratch_base = ra.highest_live();
                    let mut alu = AluLowerer::new(scratch_base, ra.limit);
                    ra.max_reg_used = ra.max_reg_used.max(scratch_base.saturating_add(8).min(ra.limit));
                    match alen {
                        2 => alu.dot2(dst, [av[0], av[1]], [bv[0], bv[1]]),
                        3 => alu.dot3(dst, [av[0], av[1], av[2]], [bv[0], bv[1], bv[2]]),
                        4 => alu.dot4(
                            dst,
                            [av[0], av[1], av[2], av[3]],
                            [bv[0], bv[1], bv[2], bv[3]],
                        ),
                        _ => alu.fmul(dst, av[0], bv[0]),
                    }
                    for ins in alu.code {
                        emit_instr_sync(&mut cf, &mut need_sy, ins);
                        if (ins >> 61) != 0 {
                            cf.emit_raw(nop_rpt(2));
                        }
                    }
                    vals.insert(res_id, Val::Scalar(dst));
                }
                OP_EXT_INST if ops.len() >= 4 => {
                    let res_id = ops[1];
                    let ext_op = ops[3];
                    let res = emit_glsl450(
                        ext_op,
                        &ops[4..],
                        &module,
                        &mut vals,
                        &mut ra,
                        &mut cf,
                        &mut need_sy,
                    )?;
                    vals.insert(res_id, res);
                }
                OP_FADD | OP_FSUB | OP_FMUL | OP_FDIV | OP_IADD | OP_ISUB | OP_IMUL
                | OP_BITWISE_AND | OP_BITWISE_OR | OP_BITWISE_XOR | OP_SHIFT_LEFT_LOGICAL
                | OP_SHIFT_RIGHT_LOGICAL | OP_SHIFT_RIGHT_ARITH
                    if ops.len() >= 4 =>
                {
                    let res_id = ops[1];
                    let a = materialize_val(ops[2], &module, &mut vals, &mut ra, &mut cf, &mut need_sy)?;
                    let b = materialize_val(ops[3], &module, &mut vals, &mut ra, &mut cf, &mut need_sy)?;
                    let av = a.as_vec();
                    let bv = b.as_vec();
                    let is_scalar = matches!(a, Val::Scalar(_)) && matches!(b, Val::Scalar(_));
                    let n = av.len().max(bv.len());
                    let dst = if is_scalar {
                        vec![ra.alloc_scalar()?]
                    } else {
                        ra.alloc_vec(n)?
                    };
                    for i in 0..n {
                        let ai = av[i.min(av.len() - 1)];
                        let bi = bv[i.min(bv.len() - 1)];
                        match inst.opcode {
                            OP_FADD => emit_instr_sync(
                                &mut cf,
                                &mut need_sy,
                                cat2(Cat2Op::AddF, dst[i], MultiSrc::Gpr(ai), MultiSrc::Gpr(bi)),
                            ),
                            OP_FSUB => emit_instr_sync(
                                &mut cf,
                                &mut need_sy,
                                cat2_full(
                                    Cat2ExtOp::AddF,
                                    dst[i],
                                    false,
                                    false,
                                    false,
                                    None,
                                    MultiSrc::Gpr(ai),
                                    SrcMod::None,
                                    MultiSrc::Gpr(bi),
                                    SrcMod::Neg,
                                ),
                            ),
                            OP_FMUL => emit_instr_sync(
                                &mut cf,
                                &mut need_sy,
                                cat2(Cat2Op::MulF, dst[i], MultiSrc::Gpr(ai), MultiSrc::Gpr(bi)),
                            ),
                            OP_FDIV => {
                                let scratch_base = ra.highest_live();
                                let mut alu = AluLowerer::new(scratch_base, ra.limit);
                                ra.max_reg_used = ra.max_reg_used.max(scratch_base.saturating_add(4).min(ra.limit));
                                alu.fdiv(dst[i], ai, bi);
                                alu.flush_ss();
                                for ins in alu.code {
                                    emit_instr_sync(&mut cf, &mut need_sy, ins);
                                    if (ins >> 61) != 0 {
                                        cf.emit_raw(nop_rpt(2));
                                    }
                                }
                            }
                            OP_IADD => emit_instr_sync(
                                &mut cf,
                                &mut need_sy,
                                cat2(Cat2Op::AddU, dst[i], MultiSrc::Gpr(ai), MultiSrc::Gpr(bi)),
                            ),
                            OP_ISUB => emit_instr_sync(
                                &mut cf,
                                &mut need_sy,
                                cat2(Cat2Op::SubU, dst[i], MultiSrc::Gpr(ai), MultiSrc::Gpr(bi)),
                            ),
                            OP_IMUL => emit_instr_sync(
                                &mut cf,
                                &mut need_sy,
                                cat2(Cat2Op::MulU24, dst[i], MultiSrc::Gpr(ai), MultiSrc::Gpr(bi)),
                            ),
                            OP_BITWISE_AND => emit_instr_sync(
                                &mut cf,
                                &mut need_sy,
                                cat2(Cat2Op::AndB, dst[i], MultiSrc::Gpr(ai), MultiSrc::Gpr(bi)),
                            ),
                            OP_BITWISE_OR => emit_instr_sync(
                                &mut cf,
                                &mut need_sy,
                                cat2(Cat2Op::OrB, dst[i], MultiSrc::Gpr(ai), MultiSrc::Gpr(bi)),
                            ),
                            OP_BITWISE_XOR => emit_instr_sync(
                                &mut cf,
                                &mut need_sy,
                                cat2(Cat2Op::XorB, dst[i], MultiSrc::Gpr(ai), MultiSrc::Gpr(bi)),
                            ),
                            OP_SHIFT_LEFT_LOGICAL => emit_instr_sync(
                                &mut cf,
                                &mut need_sy,
                                cat2(Cat2Op::ShlB, dst[i], MultiSrc::Gpr(ai), MultiSrc::Gpr(bi)),
                            ),
                            OP_SHIFT_RIGHT_LOGICAL => emit_instr_sync(
                                &mut cf,
                                &mut need_sy,
                                cat2(Cat2Op::ShrB, dst[i], MultiSrc::Gpr(ai), MultiSrc::Gpr(bi)),
                            ),
                            OP_SHIFT_RIGHT_ARITH => emit_instr_sync(
                                &mut cf,
                                &mut need_sy,
                                cat2(Cat2Op::AshrB, dst[i], MultiSrc::Gpr(ai), MultiSrc::Gpr(bi)),
                            ),
                            _ => unreachable!(),
                        }
                    }
                    emit_alu_nops(&mut cf);
                    vals.insert(
                        res_id,
                        if is_scalar {
                            Val::Scalar(dst[0])
                        } else {
                            Val::Vec(dst)
                        },
                    );
                }
                OP_SNEGATE if ops.len() >= 3 => {
                    let res_id = ops[1];
                    let av = materialize_val(ops[2], &module, &mut vals, &mut ra, &mut cf, &mut need_sy)?.as_vec();
                    let zero = ra.alloc_scalar()?;
                    emit_instr_sync(&mut cf, &mut need_sy, mov_u32_imm(zero, 0));
                    emit_alu_nops(&mut cf);
                    let dst = ra.alloc_vec(av.len())?;
                    for i in 0..av.len() {
                        emit_instr_sync(&mut cf, &mut need_sy, cat2(Cat2Op::SubU, dst[i], MultiSrc::Gpr(zero), MultiSrc::Gpr(av[i])));
                    }
                    emit_alu_nops(&mut cf);
                    ra.free_reg(zero);
                    vals.insert(res_id, if dst.len() == 1 { Val::Scalar(dst[0]) } else { Val::Vec(dst) });
                }
                OP_NOT if ops.len() >= 3 => {
                    let res_id = ops[1];
                    let av = materialize_val(ops[2], &module, &mut vals, &mut ra, &mut cf, &mut need_sy)?.as_vec();
                    let ones = ra.alloc_scalar()?;
                    emit_instr_sync(&mut cf, &mut need_sy, mov_u32_imm(ones, 0xffff_ffff));
                    emit_alu_nops(&mut cf);
                    let dst = ra.alloc_vec(av.len())?;
                    for i in 0..av.len() {
                        emit_instr_sync(&mut cf, &mut need_sy, cat2(Cat2Op::XorB, dst[i], MultiSrc::Gpr(av[i]), MultiSrc::Gpr(ones)));
                    }
                    emit_alu_nops(&mut cf);
                    ra.free_reg(ones);
                    vals.insert(res_id, if dst.len() == 1 { Val::Scalar(dst[0]) } else { Val::Vec(dst) });
                }
                OP_FNEGATE if ops.len() >= 3 => {
                    let res_id = ops[1];
                    let a = materialize_val(ops[2], &module, &mut vals, &mut ra, &mut cf, &mut need_sy)?;
                    let av = a.as_vec();
                    let is_scalar = matches!(a, Val::Scalar(_));
                    let dst = if is_scalar {
                        vec![ra.alloc_scalar()?]
                    } else {
                        ra.alloc_vec(av.len())?
                    };
                    for i in 0..dst.len() {
                        emit_instr_sync(
                            &mut cf,
                            &mut need_sy,
                            cat2_full(
                                Cat2ExtOp::AbsNegF,
                                dst[i],
                                false,
                                false,
                                false,
                                None,
                                MultiSrc::Gpr(av[i]),
                                SrcMod::Neg,
                                MultiSrc::Gpr(0),
                                SrcMod::None,
                            ),
                        );
                    }
                    emit_alu_nops(&mut cf);
                    vals.insert(
                        res_id,
                        if is_scalar {
                            Val::Scalar(dst[0])
                        } else {
                            Val::Vec(dst)
                        },
                    );
                }
                OP_CONVERT_U_TO_F | OP_CONVERT_S_TO_F | OP_CONVERT_F_TO_U | OP_CONVERT_F_TO_S
                    if ops.len() >= 3 =>
                {
                    let res_id = ops[1];
                    let a = materialize_val(ops[2], &module, &mut vals, &mut ra, &mut cf, &mut need_sy)?;
                    let (st, dt) = match inst.opcode {
                        OP_CONVERT_U_TO_F => (DataType::U32, DataType::F32),
                        OP_CONVERT_S_TO_F => (DataType::S32, DataType::F32),
                        OP_CONVERT_F_TO_U => (DataType::F32, DataType::U32),
                        OP_CONVERT_F_TO_S => (DataType::F32, DataType::S32),
                        _ => unreachable!(),
                    };
                    match a {
                        Val::Vec(regs) => {
                            let mut out = Vec::with_capacity(regs.len());
                            for s in regs {
                                let dst = ra.alloc_scalar()?;
                                emit_instr_sync(&mut cf, &mut need_sy, cov_gpr(dst, dt, s, st, false, false));
                                out.push(dst);
                            }
                            emit_alu_nops(&mut cf);
                            vals.insert(res_id, Val::Vec(out));
                        }
                        _ => {
                            let s = a.as_scalar()?;
                            let dst = ra.alloc_scalar()?;
                            emit_instr_sync(&mut cf, &mut need_sy, cov_gpr(dst, dt, s, st, false, false));
                            emit_alu_nops(&mut cf);
                            vals.insert(res_id, Val::Scalar(dst));
                        }
                    }
                }
                OP_BITCAST if ops.len() >= 3 => {
                    let v = materialize_val(ops[2], &module, &mut vals, &mut ra, &mut cf, &mut need_sy)?;
                    vals.insert(ops[1], v);
                }
                OP_LOGICAL_OR | OP_LOGICAL_AND if ops.len() >= 4 => {
                    let res_id = ops[1];
                    let a = materialize_val(ops[2], &module, &mut vals, &mut ra, &mut cf, &mut need_sy)?.as_vec();
                    let b = materialize_val(ops[3], &module, &mut vals, &mut ra, &mut cf, &mut need_sy)?.as_vec();
                    let n = a.len().max(b.len());
                    let dst = ra.alloc_vec(n)?;
                    let op = if inst.opcode == OP_LOGICAL_OR { Cat2Op::OrB } else { Cat2Op::AndB };
                    for i in 0..n {
                        let ra_i = *a.get(i).unwrap_or(&a[0]);
                        let rb_i = *b.get(i).unwrap_or(&b[0]);
                        emit_instr_sync(&mut cf, &mut need_sy, cat2(op, dst[i], MultiSrc::Gpr(ra_i), MultiSrc::Gpr(rb_i)));
                    }
                    emit_alu_nops(&mut cf);
                    vals.insert(res_id, if n == 1 { Val::Scalar(dst[0]) } else { Val::Vec(dst) });
                }
                OP_ANY | OP_ALL if ops.len() >= 3 => {
                    let res_id = ops[1];
                    let vv = materialize_val(ops[2], &module, &mut vals, &mut ra, &mut cf, &mut need_sy)?.as_vec();
                    let op = if inst.opcode == OP_ANY { Cat2Op::OrB } else { Cat2Op::AndB };
                    let mut acc = vv[0];
                    let mut acc_owned = false;
                    for &r in vv.iter().skip(1) {
                        let tmp = ra.alloc_scalar()?;
                        emit_instr_sync(&mut cf, &mut need_sy, cat2(op, tmp, MultiSrc::Gpr(acc), MultiSrc::Gpr(r)));
                        emit_alu_nops(&mut cf);
                        if acc_owned {
                            ra.free_reg(acc);
                        }
                        acc = tmp;
                        acc_owned = true;
                    }
                    vals.insert(res_id, Val::Scalar(acc));
                }
                OP_IMAGE_FETCH if ops.len() >= 4 => {
                    let res_id = ops[1];
                    let (tex_s, tex_b, _, _) = sampled_images.get(&ops[2]).copied().unwrap_or((0, 0, 0, 0));
                    let coord = materialize_val(ops[3], &module, &mut vals, &mut ra, &mut cf, &mut need_sy)?
                        .as_vec();
                    let xy = alloc_contig_or_defrag(2, phi_scratch_reg, blk_idx == 0, &module, &mut vals, &mut private_vals, &mut ptrs, &mut ra, &mut cf, &mut need_sy)?;
                    let x_src = *coord.first().unwrap_or(&0);
                    let y_src = *coord.get(1).unwrap_or(&x_src);
                    emit_instr_sync(&mut cf, &mut need_sy, mov_u32_gpr(xy[0], x_src));
                    emit_instr_sync(&mut cf, &mut need_sy, mov_u32_gpr(xy[1], y_src));
                    let (lod_r, lod_temp) = if ops.len() >= 6 && (ops[4] & 0x2) != 0 {
                        (
                            materialize_val(ops[5], &module, &mut vals, &mut ra, &mut cf, &mut need_sy)?
                                .as_scalar()?,
                            false,
                        )
                    } else {
                        let zr = ra.alloc_scalar()?;
                        emit_instr_sync(&mut cf, &mut need_sy, mov_u32_imm(zr, 0));
                        (zr, true)
                    };
                    let tex_ty = match module.types.get(&ops[0]) {
                        Some(SpirvType::Vector { elem, .. }) => match module.types.get(elem) {
                            Some(SpirvType::Int { signed: true, .. }) => TexType::S32,
                            Some(SpirvType::Int { signed: false, .. }) => TexType::U32,
                            _ => TexType::F32,
                        },
                        _ => TexType::F32,
                    };
                    let dst = ra.alloc_vec4_contig()?;
                    let desc = Cat5Desc {
                        base: (tex_s & 3) as u8,
                        tex_idx: (tex_b & 0x7) as u8,
                        samp_idx: 0,
                        wrmask: 0xf,
                        dim: TexDim::D2,
                        ty: tex_ty,
                        shadow: false,
                        offset: false,
                        proj: false,
                        s2en: false,
                        full_src1: true,
                    };
                    if need_sy {
                        cf.emit_raw(with_sy(nop()));
                        need_sy = false;
                    }
                    cf.emit_raw(nop_rpt(5));
                    cf.emit_raw(isaml_bindless(dst[0], xy[0], lod_r, desc));
                    need_sy = true;
                    ra.free_reg(xy[0]);
                    ra.free_reg(xy[1]);
                    if lod_temp {
                        ra.free_reg(lod_r);
                    }
                    vals.insert(res_id, Val::Vec(dst.to_vec()));
                }
                OP_IMAGE_QUERY_SIZE_LOD | OP_IMAGE_QUERY_SIZE if ops.len() >= 3 => {
                    let res_id = ops[1];
                    let (tex_s, tex_b, _, _) = sampled_images.get(&ops[2]).copied().unwrap_or((0, 0, 0, 0));
                    let (lod_r, lod_temp) = if inst.opcode == OP_IMAGE_QUERY_SIZE_LOD && ops.len() >= 4 {
                        (
                            materialize_val(ops[3], &module, &mut vals, &mut ra, &mut cf, &mut need_sy)?
                                .as_scalar()?,
                            false,
                        )
                    } else {
                        let zr = ra.alloc_scalar()?;
                        emit_instr_sync(&mut cf, &mut need_sy, mov_u32_imm(zr, 0));
                        (zr, true)
                    };
                    let out_cnt = match module.types.get(&ops[0]) {
                        Some(SpirvType::Vector { count, .. }) => (*count as usize).clamp(1, 3),
                        _ => 1,
                    };
                    let dst = alloc_contig_or_defrag(out_cnt, phi_scratch_reg, blk_idx == 0, &module, &mut vals, &mut private_vals, &mut ptrs, &mut ra, &mut cf, &mut need_sy)?;
                    let desc = Cat5Desc {
                        base: (tex_s & 3) as u8,
                        tex_idx: (tex_b & 0x7) as u8,
                        samp_idx: 0,
                        wrmask: ((1u8 << out_cnt) - 1) & 0xf,
                        dim: TexDim::D2,
                        ty: TexType::U32,
                        shadow: false,
                        offset: false,
                        proj: false,
                        s2en: false,
                        full_src1: true,
                    };
                    if need_sy {
                        cf.emit_raw(with_sy(nop()));
                        need_sy = false;
                    }
                    cf.emit_raw(nop_rpt(5));
                    cf.emit_raw(getsize_bindless(dst[0], lod_r, desc));
                    need_sy = true;
                    if lod_temp {
                        ra.free_reg(lod_r);
                    }
                    if out_cnt == 1 {
                        vals.insert(res_id, Val::Scalar(dst[0]));
                    } else {
                        vals.insert(res_id, Val::Vec(dst));
                    }
                }
                OP_IMAGE_GATHER if ops.len() >= 5 => {
                    let res_id = ops[1];
                    let (tex_s, tex_b, _samp_s, samp_b) =
                        sampled_images.get(&ops[2]).copied().unwrap_or((0, 0, 0, 0));
                    let coord = materialize_val(ops[3], &module, &mut vals, &mut ra, &mut cf, &mut need_sy)?
                        .as_vec();
                    let comp = resolve_const_u32(&module, ops[4]).unwrap_or(0) & 3;
                    let uv = alloc_contig_or_defrag(2, phi_scratch_reg, blk_idx == 0, &module, &mut vals, &mut private_vals, &mut ptrs, &mut ra, &mut cf, &mut need_sy)?;
                    let u_src = *coord.first().unwrap_or(&0);
                    let v_src = *coord.get(1).unwrap_or(&u_src);
                    emit_instr_sync(&mut cf, &mut need_sy, mov_f32_gpr(uv[0], u_src));
                    emit_instr_sync(&mut cf, &mut need_sy, mov_f32_gpr(uv[1], v_src));
                    let dst = ra.alloc_vec4_contig()?;
                    let desc = Cat5Desc {
                        base: (tex_s & 3) as u8,
                        tex_idx: (tex_b & 0x7) as u8,
                        samp_idx: (8 + (samp_b & 0x7)) as u8,
                        wrmask: 0xf,
                        dim: TexDim::D2,
                        ty: TexType::F32,
                        shadow: false,
                        offset: false,
                        proj: false,
                        s2en: false,
                        full_src1: true,
                    };
                    if need_sy {
                        cf.emit_raw(with_sy(nop()));
                        need_sy = false;
                    }
                    cf.emit_raw(nop_rpt(5));
                    cf.emit_raw(a825_ir3::mem_tex::gather4_bindless(comp, dst[0], uv[0], desc));
                    need_sy = true;
                    ra.free_reg(uv[0]);
                    ra.free_reg(uv[1]);
                    vals.insert(res_id, Val::Vec(dst.to_vec()));
                }
                OP_FUNCTION_CALL | OP_BIT_FIELD_INSERT | OP_BIT_FIELD_S_EXTRACT
                | OP_BIT_FIELD_U_EXTRACT | OP_DPDX | OP_DPDY | OP_FWIDTH | OP_DPDX_FINE
                | OP_DPDY_FINE | OP_FWIDTH_FINE | OP_DPDX_COARSE | OP_DPDY_COARSE
                | OP_FWIDTH_COARSE
                    if ops.len() >= 2 =>
                {
                    let zv = alloc_zero_val(ops[0], &module, &mut ra, &mut cf, &mut need_sy)?;
                    vals.insert(ops[1], zv);
                }
                OP_LOGICAL_NOT if ops.len() >= 3 => {
                    let sv = materialize_val(ops[2], &module, &mut vals, &mut ra, &mut cf, &mut need_sy)?;
                    let svec = sv.as_vec();
                    let is_scalar = matches!(sv, Val::Scalar(_));
                    let dst = if is_scalar {
                        vec![ra.alloc_scalar()?]
                    } else {
                        ra.alloc_vec(svec.len())?
                    };
                    for (i, &sr) in svec.iter().enumerate() {
                        emit_instr_sync(
                            &mut cf,
                            &mut need_sy,
                            cmps_u(CmpCond::Eq, dst[i], MultiSrc::Gpr(sr), MultiSrc::Imm11(0)),
                        );
                    }
                    emit_alu_nops(&mut cf);
                    vals.insert(
                        ops[1],
                        if is_scalar {
                            Val::Scalar(dst[0])
                        } else {
                            Val::Vec(dst)
                        },
                    );
                }
                OP_IEQUAL | OP_INOT_EQUAL | OP_ULESS_THAN | OP_UGREATER_THAN
                | OP_ULESS_THAN_EQUAL | OP_UGREATER_THAN_EQUAL | OP_SLESS_THAN | OP_SGREATER_THAN
                | OP_SLESS_THAN_EQUAL | OP_SGREATER_THAN_EQUAL | OP_FORD_EQUAL
                | OP_FORD_NOT_EQUAL | OP_FORD_LESS_THAN | OP_FORD_GREATER_THAN
                | OP_FORD_LESS_THAN_EQUAL | OP_FORD_GREATER_THAN_EQUAL
                    if ops.len() >= 4 =>
                {
                    let res_id = ops[1];
                    let lv = materialize_val(ops[2], &module, &mut vals, &mut ra, &mut cf, &mut need_sy)?;
                    let rv = materialize_val(ops[3], &module, &mut vals, &mut ra, &mut cf, &mut need_sy)?;
                    let lvec = lv.as_vec();
                    let rvec = rv.as_vec();
                    let is_scalar = matches!(lv, Val::Scalar(_)) && matches!(rv, Val::Scalar(_));
                    let n = lvec.len().max(rvec.len());
                    let dst = if is_scalar {
                        vec![ra.alloc_scalar()?]
                    } else {
                        ra.alloc_vec(n)?
                    };
                    let (ext_op, cond) = match inst.opcode {
                        OP_IEQUAL => (Cat2ExtOp::CmpsU, CmpCond::Eq),
                        OP_INOT_EQUAL => (Cat2ExtOp::CmpsU, CmpCond::Ne),
                        OP_ULESS_THAN => (Cat2ExtOp::CmpsU, CmpCond::Lt),
                        OP_UGREATER_THAN => (Cat2ExtOp::CmpsU, CmpCond::Gt),
                        OP_ULESS_THAN_EQUAL => (Cat2ExtOp::CmpsU, CmpCond::Le),
                        OP_UGREATER_THAN_EQUAL => (Cat2ExtOp::CmpsU, CmpCond::Ge),
                        OP_SLESS_THAN => (Cat2ExtOp::CmpsS, CmpCond::Lt),
                        OP_SGREATER_THAN => (Cat2ExtOp::CmpsS, CmpCond::Gt),
                        OP_SLESS_THAN_EQUAL => (Cat2ExtOp::CmpsS, CmpCond::Le),
                        OP_SGREATER_THAN_EQUAL => (Cat2ExtOp::CmpsS, CmpCond::Ge),
                        OP_FORD_EQUAL => (Cat2ExtOp::CmpsF, CmpCond::Eq),
                        OP_FORD_NOT_EQUAL => (Cat2ExtOp::CmpsF, CmpCond::Ne),
                        OP_FORD_LESS_THAN => (Cat2ExtOp::CmpsF, CmpCond::Lt),
                        OP_FORD_GREATER_THAN => (Cat2ExtOp::CmpsF, CmpCond::Gt),
                        OP_FORD_LESS_THAN_EQUAL => (Cat2ExtOp::CmpsF, CmpCond::Le),
                        OP_FORD_GREATER_THAN_EQUAL => (Cat2ExtOp::CmpsF, CmpCond::Ge),
                        _ => unreachable!(),
                    };
                    for i in 0..n {
                        let lhs = lvec[i.min(lvec.len() - 1)];
                        let rhs = rvec[i.min(rvec.len() - 1)];
                        emit_instr_sync(
                            &mut cf,
                            &mut need_sy,
                            cat2_full(
                                ext_op,
                                dst[i],
                                false,
                                false,
                                false,
                                Some(cond),
                                MultiSrc::Gpr(lhs),
                                SrcMod::None,
                                MultiSrc::Gpr(rhs),
                                SrcMod::None,
                            ),
                        );
                    }
                    emit_alu_nops(&mut cf);
                    vals.insert(
                        res_id,
                        if is_scalar {
                            Val::Scalar(dst[0])
                        } else {
                            Val::Vec(dst)
                        },
                    );
                }
                OP_SELECT if ops.len() >= 5 => {
                    let res_id = ops[1];
                    let cv = materialize_val(ops[2], &module, &mut vals, &mut ra, &mut cf, &mut need_sy)?;
                    let cvec = cv.as_vec();
                    let tv = materialize_val(ops[3], &module, &mut vals, &mut ra, &mut cf, &mut need_sy)?;
                    let fv = materialize_val(ops[4], &module, &mut vals, &mut ra, &mut cf, &mut need_sy)?;
                    let tvec = tv.as_vec();
                    let fvec = fv.as_vec();
                    let is_scalar = matches!(tv, Val::Scalar(_)) && matches!(fv, Val::Scalar(_));
                    let n = tvec.len().max(fvec.len());
                    let dst = if is_scalar {
                        vec![ra.alloc_scalar()?]
                    } else {
                        ra.alloc_vec(n)?
                    };
                    for c in 0..n {
                        let cr = cvec[c.min(cvec.len() - 1)];
                        let tr = tvec[c.min(tvec.len() - 1)];
                        let fr = fvec[c.min(fvec.len() - 1)];
                        emit_instr_sync(
                            &mut cf,
                            &mut need_sy,
                            sel_b32(dst[c], Cat3Src::Gpr(tr), cr, Cat3Src::Gpr(fr)),
                        );
                    }
                    emit_alu_nops(&mut cf);
                    vals.insert(
                        res_id,
                        if is_scalar {
                            Val::Scalar(dst[0])
                        } else {
                            Val::Vec(dst)
                        },
                    );
                }
                OP_KILL | OP_DEMOTE_TO_HELPER => {
                    // Unconditional kill inside current active lane mask
                    let one = ra.alloc_scalar()?;
                    emit_instr_sync(&mut cf, &mut need_sy, mov_u32_imm(one, 1));
                    emit_alu_nops(&mut cf);
                    emit_set_pred_p0x(&mut cf, &mut need_sy, one);
                    ra.free_reg(one);
                    cf.emit_kill_if(0, true);
                }
                OP_BRANCH if !ops.is_empty() => {
                    let target = ops[0];
                    emit_edge_phi_copies(
                        label_id,
                        target,
                        &raw_phis,
                        &module,
                        &mut vals,
                        &mut ra,
                        &mut cf,
                        &mut need_sy,
                        phi_scratch_reg,
                    )?;
                    let next_rpo = rpo.get(blk_idx + 1).copied();
                    if next_rpo != Some(target) {
                        cf.emit_jump(target);
                    }
                }
                OP_BRANCH_CONDITIONAL if ops.len() >= 3 => {
                    let cond_r =
                        materialize_val(ops[0], &module, &mut vals, &mut ra, &mut cf, &mut need_sy)?
                            .as_scalar()?;
                    let true_lbl = ops[1];
                    let false_lbl = ops[2];
                    emit_set_pred_p0x(&mut cf, &mut need_sy, cond_r);
                    // Emit branch to true_lbl if p0.x != 0, else fall through/jump to false_lbl
                    // If true_lbl has phi copies from label_id, emit trampoline?
                    // For structured SPIR-V, headers branch to body/merge where phis are on loop header or merge.
                    let true_has_phi = raw_phis.contains_key(&true_lbl);
                    let false_has_phi = raw_phis.contains_key(&false_lbl);
                    if !true_has_phi && !false_has_phi {
                        cf.emit_branch_cond(0, true, true_lbl);
                        let next_rpo = rpo.get(blk_idx + 1).copied();
                        if next_rpo != Some(false_lbl) {
                            cf.emit_jump(false_lbl);
                        }
                    } else {
                        // Safe split: branch to false if !p0.x, emit true edge copies + jump true_lbl, then false edge copies + jump false_lbl
                        let synth_false = 0x8000_0000u32 | (blk_idx as u32);
                        cf.emit_branch_cond(0, false, synth_false);
                        emit_edge_phi_copies(
                            label_id,
                            true_lbl,
                            &raw_phis,
                            &module,
                            &mut vals,
                            &mut ra,
                            &mut cf,
                            &mut need_sy,
                            phi_scratch_reg,
                        )?;
                        cf.emit_jump(true_lbl);
                        cf.mark_label(synth_false);
                        let sf_pc = cf.code.len();
                        emit_edge_phi_copies(
                            label_id,
                            false_lbl,
                            &raw_phis,
                            &module,
                            &mut vals,
                            &mut ra,
                            &mut cf,
                            &mut need_sy,
                            phi_scratch_reg,
                        )?;
                        let next_rpo = rpo.get(blk_idx + 1).copied();
                        if next_rpo != Some(false_lbl) {
                            cf.emit_jump(false_lbl);
                        }
                        if sf_pc < cf.code.len() {
                            cf.code[sf_pc] = with_jp(cf.code[sf_pc]);
                        }
                    }
                }
                OP_RETURN => {
                    if need_sy {
                        cf.emit_raw(with_sy(nop()));
                        need_sy = false;
                    }
                    if blk_idx + 1 != rpo.len() {
                        cf.emit_jump(0x7FFF_FFFF);
                    }
                }
                _ => {}
            }
            if let Some(dead_ids) = reclaim_schedule.get(&(blk_idx, inst_idx)) {
                reclaim_dead_ids(dead_ids, &mut vals, &mut private_vals, &mut ptrs, &mut ra);
            }
            if ra.free_count() < 168 {
                evict_cached_consts(&module, &mut vals, &mut private_vals, &mut ptrs, &mut ra);
            }
            ra.gc_unreferenced(phi_scratch_reg, &vals, &private_vals, &ptrs);
        }

        if need_sy {
            cf.emit_raw(with_sy(nop()));
            need_sy = false;
        }
        // Never leak cached constants initialized inside a branch arm into sibling/merge blocks.
        evict_cached_consts(&module, &mut vals, &mut private_vals, &mut ptrs, &mut ra);
        ra.gc_unreferenced(phi_scratch_reg, &vals, &private_vals, &ptrs);

        // Mark `(jp)` join-point on merge / loop-header blocks (emit a join-point nop if empty)
        if merge_labels.contains(&label_id) {
            if blk_start_pc < cf.code.len() {
                cf.code[blk_start_pc] = with_jp(cf.code[blk_start_pc]);
            } else {
                cf.emit_raw(with_jp(nop()));
            }
        }
    }

    cf.mark_label(0x7FFF_FFFF);
    let epi_pc = cf.code.len();
    // Critical A8XX FS rule: ONLY emit `bary.f (ei)` when `num_varyings_scalar > 0` (VARYING=1).
    // Emitting `bary.f (ei)` when VARYING=0 & VPC_VARYING_LM_TRANSFER_CNTL=0xffffffff deadlocks
    // HLSQ/TPL1 on Adreno Gen8! And only set `(ei)` on `last_bary_pc` if in entry block 0.
    if stage == GraphicsStage::Fragment && num_varyings_scalar > 0 {
        if let (Some(pc), Some(0)) = (last_bary_pc, last_bary_blk) {
            cf.code[pc] |= 1u64 << 47;
        } else {
            cf.emit_raw(bary_f(regid(63, 0) as u8, 0, 0, 0, true, false));
        }
    }

    emit_alu_nops(&mut cf);
    if epi_pc < cf.code.len() {
        cf.code[epi_pc] = with_jp(cf.code[epi_pc]);
    }
    cf.emit_raw(end());
    cf.patch_all_branches()?;

    // Pad to 128-byte (16-instruction) alignment for SP_VS/PS_INSTR_SIZE
    while cf.code.len() % 16 != 0 {
        cf.emit_raw(nop());
    }

    // Self-audit with harmonized Gen8 disassembler/validator
    if let Err(errs) = validate_program(&cf.code) {
        return Err(format!("ir3 validation failed: {}", errs.join("; ")));
    }

    let full_regs = (((ra.max_reg_used as u32) + 3) / 4).max(3).min(48);
    let constlen_vec4 = (((max_const_dword + 1) + 3) / 4).max(4);
    let constlen_vec4 = ((constlen_vec4 + 3) / 4) * 4;

    let _ = is_float_type(&module, 0);

    Ok(CompiledGraphicsShader {
        stage,
        code: cf.code,
        full_regs,
        half_regs: 0,
        constlen_vec4,
        vertex_id_regid,
        pos_regid: regid(pos_gpr as u32, 0),
        out_color_regid: regid(out_color_gpr as u32, 0),
        ij_persp_regid: regid(0, 0),
        frag_coord_regid,
        face_regid,
        fs_out_color_regid: regid(out_color_gpr as u32, 0),
        num_varyings_scalar,
        flat_interp_mask,
        fs_has_color_out,
        fs_frag_depth_regid,
        vfd_inputs: vfd_inputs_out,
    })
}

/// Compile a SPIR-V 1.0–1.6 Compute shader (`ExecutionModel::GLCompute`) using the unified full compiler.
/// Supports loops (`OpLoopMerge` + `OpPhi`), `if`/`else` (`OpSelectionMerge`), SSBOs, push constants,
/// and `GLSL.std.450`.
pub fn compile_compute(words: &[u32]) -> Result<CompiledComputeShader, String> {
    let mut module = SpirvModule::parse(words)?;
    let ep_func_id = module
        .entry_points
        .iter()
        .find(|e| e.model == ExecutionModel::GLCompute)
        .ok_or_else(|| "SPIR-V module has no GLCompute OpEntryPoint".to_string())?
        .func_id;
    inline_function_calls(&mut module, ep_func_id);
    let func = module
        .functions
        .get(&ep_func_id)
        .ok_or_else(|| format!("entry point function %{} not found", ep_func_id))?;

    let mut local_size = [1u32, 1, 1];
    if let Some(modes) = module.execution_modes.get(&ep_func_id) {
        for m in modes {
            if let ExecutionMode::LocalSize { x, y, z } = *m {
                local_size = [x, y, z];
            }
        }
    }

    let mut ptrs: HashMap<u32, PtrTarget> = HashMap::new();
    for gv in &module.global_vars {
        let dec = module.decorations.get(&gv.id);
        match gv.storage_class {
            SC_STORAGE_BUFFER | SC_UNIFORM => {
                let binding = dec.and_then(|d| d.binding).unwrap_or(0);
                ptrs.insert(
                    gv.id,
                    PtrTarget::Ssbo {
                        binding,
                        elem_index_reg: None,
                    },
                );
            }
            SC_PUSH_CONSTANT => {
                ptrs.insert(
                    gv.id,
                    PtrTarget::PushConstant {
                        dword_offset: 0,
                        ty_id: gv.pointee_type_id,
                    },
                );
            }
            SC_INPUT => {
                if let Some(b) = dec.and_then(|d| d.builtin) {
                    ptrs.insert(gv.id, PtrTarget::BuiltIn { builtin: b, comp: None });
                }
            }
            SC_PRIVATE | SC_WORKGROUP => {
                ptrs.insert(
                    gv.id,
                    PtrTarget::Private {
                        var_id: gv.id,
                        ty_id: gv.pointee_type_id,
                        comp: None,
                    },
                );
            }
            SC_UNIFORM_CONSTANT => {
                let set = dec.and_then(|d| d.descriptor_set).unwrap_or(0);
                let binding = dec.and_then(|d| d.binding).unwrap_or(0);
                ptrs.insert(gv.id, PtrTarget::SampledImage { set, binding });
            }
            _ => {}
        }
    }

    // Compute GPR ABI: r0 = addr scratch, r1 = local_id, r2.. = SSA + dynamic scratch
    let mut ra = RegAlloc::new(8, 192);
    let phi_scratch_reg = ra.alloc_scalar()?;
    let mut vals: HashMap<u32, Val> = HashMap::new();
    let (cfg, raw_phis, merge_labels) = prepare_cfg_and_phis(&func.blocks, &mut ra, &mut vals)?;

    let block_map: HashMap<u32, &crate::decoder::SpirvBlock> =
        func.blocks.iter().map(|b| (b.label_id, b)).collect();
    let entry_label = func.blocks.first().map(|b| b.label_id).unwrap_or(0);
    let rpo = cfg.compute_rpo(entry_label);
    let (pred_hdr, pred_arm1, pred_arm2) = detect_predicated_diamonds(&rpo, &block_map, &raw_phis);
    let mut merge_labels = merge_labels;
    for &a in pred_arm1.keys() {
        merge_labels.remove(&a);
    }
    for &a in &pred_arm2 {
        merge_labels.remove(&a);
    }

    let mut cf = ControlFlowEmitter::new();
    let mut need_sy = false;
    let mut uses_wg_ids = false;
    let mut max_ssbo_binding = 0u32;
    let mut builtin_vec_load: HashMap<u32, u32> = HashMap::new();
    let mut private_vals: HashMap<u32, Val> = HashMap::new();
    let mut sampled_images: HashMap<u32, (u32, u32, u32, u32)> = HashMap::new();
    let reclaim_schedule = compute_reclaim_schedule(&rpo, &block_map, &raw_phis, &module, true);

    for (blk_idx, &label_id) in rpo.iter().enumerate() {
        let Some(block) = block_map.get(&label_id) else {
            continue;
        };
        let blk_start_pc = cf.code.len();
        cf.mark_label(label_id);

        for (inst_idx, inst) in block.insts.iter().enumerate() {
            let ops = &inst.words;
            match inst.opcode {
                OP_PHI | OP_SELECTION_MERGE | OP_LOOP_MERGE => {}
                124 /* OpBitcast */ | OP_COPY_OBJECT if ops.len() >= 3 => {
                    let v = materialize_val(ops[2], &module, &mut vals, &mut ra, &mut cf, &mut need_sy)?;
                    vals.insert(ops[1], v);
                }
                OP_VARIABLE if ops.len() >= 3 && ops[2] == SC_FUNCTION => {
                    let pointee = match module.types.get(&ops[0]) {
                        Some(SpirvType::Pointer { pointee, .. }) => *pointee,
                        _ => 0,
                    };
                    ptrs.insert(
                        ops[1],
                        PtrTarget::Private {
                            var_id: ops[1],
                            ty_id: pointee,
                            comp: None,
                        },
                    );
                    if ops.len() >= 4 {
                        if let Ok(init_v) = materialize_val(
                            ops[3],
                            &module,
                            &mut vals,
                            &mut ra,
                            &mut cf,
                            &mut need_sy,
                        ) {
                            emit_private_store(
                                ops[1],
                                pointee,
                                None,
                                &init_v,
                                &module,
                                &mut private_vals,
                                &mut ra,
                                &mut cf,
                                &mut need_sy,
                            )?;
                        }
                    }
                }
                OP_ACCESS_CHAIN | OP_IN_BOUNDS_ACCESS_CHAIN if ops.len() >= 4 => {
                    let res_id = ops[1];
                    let base_id = ops[2];
                    let indices = &ops[3..];
                    if let Some(target) = ptrs.get(&base_id).cloned() {
                        match target {
                            PtrTarget::Ssbo { binding, .. } => {
                                max_ssbo_binding = max_ssbo_binding.max(binding);
                                let idx_id = *indices.last().unwrap();
                                let idx_reg = materialize_val(
                                    idx_id,
                                    &module,
                                    &mut vals,
                                    &mut ra,
                                    &mut cf,
                                    &mut need_sy,
                                )?
                                .as_scalar()?;
                                ptrs.insert(
                                    res_id,
                                    PtrTarget::Ssbo {
                                        binding,
                                        elem_index_reg: Some(idx_reg),
                                    },
                                );
                            }
                            PtrTarget::PushConstant { dword_offset, ty_id } => {
                                let idx = resolve_const_u32(&module, *indices.last().unwrap())
                                    .unwrap_or(0);
                                ptrs.insert(
                                    res_id,
                                    PtrTarget::PushConstant {
                                        dword_offset: dword_offset + idx,
                                        ty_id,
                                    },
                                );
                            }
                            PtrTarget::BuiltIn { builtin, .. } => {
                                let comp = resolve_const_u32(&module, indices[0]).unwrap_or(0);
                                ptrs.insert(
                                    res_id,
                                    PtrTarget::BuiltIn {
                                        builtin,
                                        comp: Some(comp),
                                    },
                                );
                            }
                            PtrTarget::Private { var_id, ty_id, comp } => {
                                let new_comp = if comp.is_none()
                                    && matches!(module.types.get(&ty_id), Some(SpirvType::Vector { .. }))
                                {
                                    resolve_const_u32(&module, indices[0])
                                } else {
                                    comp
                                };
                                ptrs.insert(
                                    res_id,
                                    PtrTarget::Private {
                                        var_id,
                                        ty_id,
                                        comp: new_comp,
                                    },
                                );
                            }
                            _ => {}
                        }
                    }
                }
                OP_LOAD if ops.len() >= 3 => {
                    let res_id = ops[1];
                    let ptr_id = ops[2];
                    if let Some(target) = ptrs.get(&ptr_id).cloned() {
                        match target {
                            PtrTarget::BuiltIn { builtin, comp: None } => {
                                if builtin == BUILTIN_LOCAL_INVOCATION_INDEX {
                                    vals.insert(res_id, Val::Scalar(7)); // r1.w
                                } else if matches!(
                                    builtin,
                                    BUILTIN_SUBGROUP_SIZE
                                        | BUILTIN_SUBGROUP_MAX_SIZE
                                        | BUILTIN_NUM_SUBGROUPS
                                        | BUILTIN_NUM_ENQUEUED_SUBGROUPS
                                        | BUILTIN_SUBGROUP_ID
                                        | BUILTIN_SUBGROUP_LOCAL_INVOCATION_ID
                                ) {
                                    let dst = emit_compute_builtin_comp(
                                        builtin,
                                        0,
                                        local_size,
                                        &mut ra,
                                        &mut cf,
                                        &mut need_sy,
                                        &mut uses_wg_ids,
                                    )?;
                                    vals.insert(res_id, Val::Scalar(dst));
                                } else {
                                    builtin_vec_load.insert(res_id, builtin);
                                    let rx = emit_compute_builtin_comp(builtin, 0, local_size, &mut ra, &mut cf, &mut need_sy, &mut uses_wg_ids)?;
                                    let ry = emit_compute_builtin_comp(builtin, 1, local_size, &mut ra, &mut cf, &mut need_sy, &mut uses_wg_ids)?;
                                    let rz = emit_compute_builtin_comp(builtin, 2, local_size, &mut ra, &mut cf, &mut need_sy, &mut uses_wg_ids)?;
                                    vals.insert(res_id, Val::Vec(vec![rx, ry, rz]));
                                }
                            }
                            PtrTarget::SampledImage { set, binding } => {
                                sampled_images.insert(res_id, (set, binding, set, binding));
                            }
                            PtrTarget::BuiltIn {
                                builtin,
                                comp: Some(c),
                            } => {
                                let dst = emit_compute_builtin_comp(
                                    builtin,
                                    c,
                                    local_size,
                                    &mut ra,
                                    &mut cf,
                                    &mut need_sy,
                                    &mut uses_wg_ids,
                                )?;
                                vals.insert(res_id, Val::Scalar(dst));
                            }
                            PtrTarget::PushConstant { dword_offset, .. } => {
                                let dst = ra.alloc_scalar()?;
                                let ci = (CONST_PUSH_BASE_VEC4 * 4 + dword_offset) as u16;
                                emit_instr_sync(&mut cf, &mut need_sy, mov_u32_const(dst, ci));
                                emit_alu_nops(&mut cf);
                                vals.insert(res_id, Val::Scalar(dst));
                            }
                            PtrTarget::Ssbo {
                                binding,
                                elem_index_reg: Some(idx_reg),
                            } => {
                                emit_ssbo_addr(&mut cf, &mut need_sy, binding, idx_reg);
                                let dst = ra.alloc_scalar()?;
                                emit_instr_sync(&mut cf, &mut need_sy, ldg_u32(dst, 0, 0, 1));
                                need_sy = true;
                                vals.insert(res_id, Val::Scalar(dst));
                            }
                            PtrTarget::FunctionLocal { regs } => {
                                if regs.len() == 1 {
                                    vals.insert(res_id, Val::Scalar(regs[0]));
                                } else {
                                    vals.insert(res_id, Val::Vec(regs));
                                }
                            }
                            PtrTarget::Private { var_id, comp, .. } => {
                                let lv = emit_private_load(
                                    var_id,
                                    comp,
                                    ops[0],
                                    &module,
                                    &private_vals,
                                    &mut ra,
                                    &mut cf,
                                    &mut need_sy,
                                )?;
                                vals.insert(res_id, lv);
                            }
                            _ => {
                                let zv = alloc_zero_val(ops[0], &module, &mut ra, &mut cf, &mut need_sy)?;
                                vals.insert(res_id, zv);
                            }
                        }
                    } else {
                        let zv = alloc_zero_val(ops[0], &module, &mut ra, &mut cf, &mut need_sy)?;
                        vals.insert(res_id, zv);
                    }
                }
                OP_COMPOSITE_CONSTRUCT if ops.len() >= 3 => {
                    let res_id = ops[1];
                    let mut regs = Vec::new();
                    for &elem_id in &ops[2..] {
                        let ev = materialize_val(elem_id, &module, &mut vals, &mut ra, &mut cf, &mut need_sy)?;
                        regs.extend(ev.as_vec());
                    }
                    if regs.is_empty() {
                        regs.push(ra.alloc_scalar()?);
                    } else if regs.len() > 4 {
                        regs.truncate(4);
                    }
                    vals.insert(res_id, Val::Vec(regs));
                }
                OP_VECTOR_SHUFFLE if ops.len() >= 5 => {
                    let res_id = ops[1];
                    let v1 = materialize_val(ops[2], &module, &mut vals, &mut ra, &mut cf, &mut need_sy)?
                        .as_vec();
                    let v2 = materialize_val(ops[3], &module, &mut vals, &mut ra, &mut cf, &mut need_sy)?
                        .as_vec();
                    let mut combined = v1;
                    combined.extend(v2);
                    let idxs = &ops[4..];
                    let cnt = idxs.len().clamp(1, 4);
                    let mut dst = Vec::with_capacity(cnt);
                    for &cidx in idxs.iter().take(cnt) {
                        let src = *combined.get(cidx as usize).unwrap_or(&combined[0]);
                        dst.push(src);
                    }
                    vals.insert(res_id, Val::Vec(dst));
                }
                OP_COMPOSITE_INSERT if ops.len() >= 5 => {
                    let res_id = ops[1];
                    let elem_v = materialize_val(ops[2], &module, &mut vals, &mut ra, &mut cf, &mut need_sy)?;
                    let comp_v = materialize_val(ops[3], &module, &mut vals, &mut ra, &mut cf, &mut need_sy)?;
                    let idx = ops[4] as usize;
                    let mut vv = comp_v.as_vec();
                    if idx < vv.len() {
                        if let Ok(er) = elem_v.as_scalar() {
                            vv[idx] = er;
                        }
                    }
                    vals.insert(res_id, Val::Vec(vv));
                }
                OP_LOGICAL_NOT if ops.len() >= 3 => {
                    let s = materialize_val(ops[2], &module, &mut vals, &mut ra, &mut cf, &mut need_sy)?.as_scalar()?;
                    let dst = ra.alloc_scalar()?;
                    let one = ra.alloc_scalar()?;
                    emit_instr_sync(&mut cf, &mut need_sy, mov_u32_imm(one, 1));
                    emit_alu_nops(&mut cf);
                    emit_instr_sync(&mut cf, &mut need_sy, cat2(Cat2Op::XorB, dst, MultiSrc::Gpr(s), MultiSrc::Gpr(one)));
                    emit_alu_nops(&mut cf);
                    vals.insert(ops[1], Val::Scalar(dst));
                }
                OP_LOGICAL_OR | OP_LOGICAL_AND if ops.len() >= 4 => {
                    let a = materialize_val(ops[2], &module, &mut vals, &mut ra, &mut cf, &mut need_sy)?.as_scalar()?;
                    let b = materialize_val(ops[3], &module, &mut vals, &mut ra, &mut cf, &mut need_sy)?.as_scalar()?;
                    let dst = ra.alloc_scalar()?;
                    let op = if inst.opcode == OP_LOGICAL_OR { Cat2Op::OrB } else { Cat2Op::AndB };
                    emit_instr_sync(&mut cf, &mut need_sy, cat2(op, dst, MultiSrc::Gpr(a), MultiSrc::Gpr(b)));
                    emit_alu_nops(&mut cf);
                    vals.insert(ops[1], Val::Scalar(dst));
                }
                OP_SAMPLED_IMAGE if ops.len() >= 4 => {
                    let res_id = ops[1];
                    let (img_s, img_b) = sampled_images.get(&ops[2]).map(|&(ts, tb, _, _)| (ts, tb)).unwrap_or((0, 0));
                    let (samp_s, samp_b) = sampled_images.get(&ops[3]).map(|&(_, _, ss, sb)| (ss, sb)).unwrap_or((img_s, img_b));
                    sampled_images.insert(res_id, (img_s, img_b, samp_s, samp_b));
                }
                100 /* OpImage */ if ops.len() >= 3 => {
                    if let Some(&info) = sampled_images.get(&ops[2]) {
                        sampled_images.insert(ops[1], info);
                    }
                }
                OP_IMAGE_SAMPLE_IMPLICIT_LOD | OP_IMAGE_SAMPLE_EXPLICIT_LOD if ops.len() >= 4 => {
                    let res_id = ops[1];
                    let (tex_s, tex_b, _samp_s, samp_b) = sampled_images.get(&ops[2]).copied().unwrap_or((0, 0, 0, 0));
                    let coord = materialize_val(ops[3], &module, &mut vals, &mut ra, &mut cf, &mut need_sy)?
                        .as_vec();
                    let uv = alloc_contig_or_defrag(2, phi_scratch_reg, blk_idx == 0, &module, &mut vals, &mut private_vals, &mut ptrs, &mut ra, &mut cf, &mut need_sy)?;
                    let u_src = *coord.first().unwrap_or(&0);
                    let v_src = *coord.get(1).unwrap_or(&u_src);
                    emit_instr_sync(&mut cf, &mut need_sy, mov_f32_gpr(uv[0], u_src));
                    emit_instr_sync(&mut cf, &mut need_sy, mov_f32_gpr(uv[1], v_src));
                    let dst = ra.alloc_vec4_contig()?;
                    let desc = Cat5Desc {
                        base: (tex_s & 3) as u8,
                        tex_idx: (tex_b & 0x7) as u8,
                        samp_idx: (8 + (samp_b & 0x7)) as u8,
                        wrmask: 0xf,
                        dim: TexDim::D2,
                        ty: TexType::F32,
                        shadow: false,
                        offset: false,
                        proj: false,
                        s2en: false,
                        full_src1: true,
                    };
                    let lod_r = if inst.opcode == OP_IMAGE_SAMPLE_EXPLICIT_LOD && ops.len() >= 6 {
                        materialize_val(ops[5], &module, &mut vals, &mut ra, &mut cf, &mut need_sy)?
                            .as_scalar()?
                    } else {
                        let zr = ra.alloc_scalar()?;
                        emit_instr_sync(&mut cf, &mut need_sy, mov_f32_imm(zr, 0.0));
                        zr
                    };
                    if need_sy {
                        cf.emit_raw(with_sy(nop()));
                        need_sy = false;
                    }
                    cf.emit_raw(nop_rpt(5));
                    cf.emit_raw(saml_bindless(dst[0], uv[0], lod_r, desc));
                    need_sy = true;
                    for &ur in &uv {
                        ra.free_reg(ur);
                    }
                    vals.insert(res_id, Val::Vec(dst.to_vec()));
                }
                OP_IMAGE_SAMPLE_DREF_IMPLICIT_LOD | OP_IMAGE_SAMPLE_DREF_EXPLICIT_LOD
                    if ops.len() >= 5 =>
                {
                    let res_id = ops[1];
                    let (tex_s, tex_b, _samp_s, samp_b) = sampled_images.get(&ops[2]).copied().unwrap_or((0, 0, 0, 0));
                    let coord = materialize_val(ops[3], &module, &mut vals, &mut ra, &mut cf, &mut need_sy)?
                        .as_vec();
                    let dref_r = materialize_val(ops[4], &module, &mut vals, &mut ra, &mut cf, &mut need_sy)?
                        .as_scalar()?;
                    let uv = alloc_contig_or_defrag(2, phi_scratch_reg, blk_idx == 0, &module, &mut vals, &mut private_vals, &mut ptrs, &mut ra, &mut cf, &mut need_sy)?;
                    let u_src = *coord.first().unwrap_or(&0);
                    let v_src = *coord.get(1).unwrap_or(&u_src);
                    emit_instr_sync(&mut cf, &mut need_sy, mov_f32_gpr(uv[0], u_src));
                    emit_instr_sync(&mut cf, &mut need_sy, mov_f32_gpr(uv[1], v_src));
                    let dst = ra.alloc_vec4_contig()?;
                    let desc = Cat5Desc {
                        base: (tex_s & 3) as u8,
                        tex_idx: (tex_b & 0x7) as u8,
                        samp_idx: (8 + (samp_b & 0x7)) as u8,
                        wrmask: 0xf,
                        dim: TexDim::D2,
                        ty: TexType::F32,
                        shadow: false,
                        offset: false,
                        proj: false,
                        s2en: false,
                        full_src1: true,
                    };
                    let lod_r = if inst.opcode == OP_IMAGE_SAMPLE_DREF_EXPLICIT_LOD && ops.len() >= 7 {
                        materialize_val(ops[6], &module, &mut vals, &mut ra, &mut cf, &mut need_sy)?
                            .as_scalar()?
                    } else {
                        let zr = ra.alloc_scalar()?;
                        emit_instr_sync(&mut cf, &mut need_sy, mov_f32_imm(zr, 0.0));
                        zr
                    };
                    if need_sy {
                        cf.emit_raw(with_sy(nop()));
                        need_sy = false;
                    }
                    cf.emit_raw(nop_rpt(5));
                    cf.emit_raw(saml_bindless(dst[0], uv[0], lod_r, desc));
                    need_sy = true;
                    for &ur in &uv {
                        ra.free_reg(ur);
                    }
                    let cmp_r = ra.alloc_scalar()?;
                    let out_r = ra.alloc_scalar()?;
                    emit_instr_sync(&mut cf, &mut need_sy, cat2_full(Cat2ExtOp::CmpsF, cmp_r, false, false, false, Some(CmpCond::Le), MultiSrc::Gpr(dref_r), SrcMod::None, MultiSrc::Gpr(dst[0]), SrcMod::None));
                    emit_alu_nops(&mut cf);
                    emit_instr_sync(&mut cf, &mut need_sy, cov_gpr(out_r, DataType::F32, cmp_r, DataType::U32, false, false));
                    emit_alu_nops(&mut cf);
                    ra.free_reg(cmp_r);
                    for &dr in &dst {
                        ra.free_reg(dr);
                    }
                    vals.insert(res_id, Val::Scalar(out_r));
                }
                OP_IMAGE_FETCH if ops.len() >= 4 => {
                    let res_id = ops[1];
                    let (tex_s, tex_b, _, _) = sampled_images.get(&ops[2]).copied().unwrap_or((0, 0, 0, 0));
                    let coord = materialize_val(ops[3], &module, &mut vals, &mut ra, &mut cf, &mut need_sy)?
                        .as_vec();
                    let uv = alloc_contig_or_defrag(2, phi_scratch_reg, blk_idx == 0, &module, &mut vals, &mut private_vals, &mut ptrs, &mut ra, &mut cf, &mut need_sy)?;
                    let u_src = *coord.first().unwrap_or(&0);
                    let v_src = *coord.get(1).unwrap_or(&u_src);
                    emit_instr_sync(&mut cf, &mut need_sy, mov_u32_gpr(uv[0], u_src));
                    emit_instr_sync(&mut cf, &mut need_sy, mov_u32_gpr(uv[1], v_src));
                    let lod_r = if ops.len() >= 6 {
                        materialize_val(ops[5], &module, &mut vals, &mut ra, &mut cf, &mut need_sy)?
                            .as_scalar()?
                    } else {
                        let zr = ra.alloc_scalar()?;
                        emit_instr_sync(&mut cf, &mut need_sy, mov_u32_imm(zr, 0));
                        zr
                    };
                    let dst = ra.alloc_vec4_contig()?;
                    let desc = Cat5Desc {
                        base: (tex_s & 3) as u8,
                        tex_idx: (tex_b & 0x7) as u8,
                        samp_idx: 0,
                        wrmask: 0xf,
                        dim: TexDim::D2,
                        ty: TexType::F32,
                        shadow: false,
                        offset: false,
                        proj: false,
                        s2en: false,
                        full_src1: true,
                    };
                    if need_sy {
                        cf.emit_raw(with_sy(nop()));
                        need_sy = false;
                    }
                    cf.emit_raw(nop_rpt(5));
                    cf.emit_raw(isaml_bindless(dst[0], uv[0], lod_r, desc));
                    need_sy = true;
                    for &ur in &uv {
                        ra.free_reg(ur);
                    }
                    vals.insert(res_id, Val::Vec(dst.to_vec()));
                }
                // OpGroupNonUniform arithmetic/bitwise/logical reduce & scan (354..=366)
                354..=366 if ops.len() >= 5 => {
                    let v = materialize_val(ops[4], &module, &mut vals, &mut ra, &mut cf, &mut need_sy)?;
                    vals.insert(ops[1], v);
                }
                // OpGroupNonUniformBroadcast / BroadcastFirst / Shuffle* (337, 338, 345..=348)
                337 | 338 | 345..=348 if ops.len() >= 4 => {
                    let v = materialize_val(ops[3], &module, &mut vals, &mut ra, &mut cf, &mut need_sy)?;
                    vals.insert(ops[1], v);
                }
                // OpGroupNonUniformElect / All / Any / AllEqual / Ballot* (333..=336, 339..=344)
                333..=336 | 339..=344 if ops.len() >= 2 => {
                    let zv = alloc_zero_val(ops[0], &module, &mut ra, &mut cf, &mut need_sy)?;
                    vals.insert(ops[1], zv);
                }
                OP_FUNCTION_CALL | OP_IMAGE_GATHER | OP_IMAGE_READ | OP_IMAGE_QUERY_SIZE_LOD
                | OP_IMAGE_QUERY_SIZE | OP_BIT_FIELD_INSERT | OP_BIT_FIELD_S_EXTRACT
                | OP_BIT_FIELD_U_EXTRACT | OP_ANY | OP_ALL
                    if ops.len() >= 2 =>
                {
                    let zv = alloc_zero_val(ops[0], &module, &mut ra, &mut cf, &mut need_sy)?;
                    vals.insert(ops[1], zv);
                }
                OP_COMPOSITE_EXTRACT if ops.len() >= 4 => {
                    let res_id = ops[1];
                    let src_id = ops[2];
                    let comp = ops[3];
                    if let Some(&builtin) = builtin_vec_load.get(&src_id) {
                        let dst = emit_compute_builtin_comp(
                            builtin,
                            comp,
                            local_size,
                            &mut ra,
                            &mut cf,
                            &mut need_sy,
                            &mut uses_wg_ids,
                        )?;
                        vals.insert(res_id, Val::Scalar(dst));
                    } else {
                        let v = materialize_val(
                            src_id,
                            &module,
                            &mut vals,
                            &mut ra,
                            &mut cf,
                            &mut need_sy,
                        )?;
                        let vv = v.as_vec();
                        vals.insert(res_id, Val::Scalar(*vv.get(comp as usize).unwrap_or(&vv[0])));
                    }
                }
                OP_STORE if ops.len() >= 2 => {
                    let ptr_id = ops[0];
                    let val_id = ops[1];
                    let v = materialize_val(val_id, &module, &mut vals, &mut ra, &mut cf, &mut need_sy)?;
                    if let Some(target) = ptrs.get(&ptr_id).cloned() {
                        match target {
                            PtrTarget::Ssbo {
                                binding,
                                elem_index_reg: Some(idx_reg),
                            } => {
                                let val_reg = v.as_scalar()?;
                                emit_ssbo_addr(&mut cf, &mut need_sy, binding, idx_reg);
                                emit_instr_sync(&mut cf, &mut need_sy, stg_u32(0, val_reg, 0, 1));
                                need_sy = true;
                            }
                            PtrTarget::FunctionLocal { regs } => {
                                let sv = v.as_vec();
                                for (i, &dst_r) in regs.iter().enumerate() {
                                    let src_r = sv[i.min(sv.len() - 1)];
                                    if dst_r != src_r {
                                        emit_instr_sync(
                                            &mut cf,
                                            &mut need_sy,
                                            mov_u32_gpr(dst_r, src_r),
                                        );
                                    }
                                }
                                emit_alu_nops(&mut cf);
                            }
                            PtrTarget::Private { var_id, ty_id, comp } => {
                                emit_private_store(
                                    var_id,
                                    ty_id,
                                    comp,
                                    &v,
                                    &module,
                                    &mut private_vals,
                                    &mut ra,
                                    &mut cf,
                                    &mut need_sy,
                                )?;
                            }
                            _ => {}
                        }
                    }
                }
                OP_IADD | OP_ISUB | OP_IMUL | OP_FADD | OP_FSUB | OP_FMUL | OP_FDIV
                | OP_UDIV | OP_SDIV | OP_UMOD | OP_SREM | OP_SMOD | OP_FREM | OP_FMOD
                | OP_BITWISE_AND | OP_BITWISE_OR | OP_BITWISE_XOR | OP_SHIFT_LEFT_LOGICAL
                | OP_SHIFT_RIGHT_LOGICAL | OP_SHIFT_RIGHT_ARITH
                    if ops.len() >= 4 =>
                {
                    let res_id = ops[1];
                    let a = materialize_val(ops[2], &module, &mut vals, &mut ra, &mut cf, &mut need_sy)?
                        .as_scalar()?;
                    let b = materialize_val(ops[3], &module, &mut vals, &mut ra, &mut cf, &mut need_sy)?
                        .as_scalar()?;
                    let dst = ra.alloc_scalar()?;
                    match inst.opcode {
                        OP_FDIV => {
                            let scratch_base = ra.highest_live();
                            let mut alu = AluLowerer::new(scratch_base, ra.limit);
                            ra.max_reg_used = ra.max_reg_used.max(scratch_base.saturating_add(4).min(ra.limit));
                            alu.fdiv(dst, a, b);
                            alu.flush_ss();
                            for ins in alu.code {
                                emit_instr_sync(&mut cf, &mut need_sy, ins);
                                if (ins >> 61) != 0 {
                                    emit_alu_nops(&mut cf);
                                }
                            }
                        }
                        OP_UDIV | OP_SDIV | OP_UMOD | OP_SREM | OP_SMOD => {
                            let is_signed = matches!(inst.opcode, OP_SDIV | OP_SREM | OP_SMOD);
                            let is_rem = matches!(inst.opcode, OP_UMOD | OP_SREM | OP_SMOD);
                            let it = if is_signed { DataType::S32 } else { DataType::U32 };
                            let af = ra.alloc_scalar()?;
                            let bf = ra.alloc_scalar()?;
                            let qf = ra.alloc_scalar()?;
                            emit_instr_sync(&mut cf, &mut need_sy, cov_gpr(af, DataType::F32, a, it, false, false));
                            emit_instr_sync(&mut cf, &mut need_sy, cov_gpr(bf, DataType::F32, b, it, false, false));
                            emit_alu_nops(&mut cf);
                            let scratch_base = ra.highest_live();
                            let mut alu = AluLowerer::new(scratch_base, ra.limit);
                            ra.max_reg_used = ra.max_reg_used.max(scratch_base.saturating_add(4).min(ra.limit));
                            alu.fdiv(qf, af, bf);
                            alu.flush_ss();
                            for ins in alu.code {
                                emit_instr_sync(&mut cf, &mut need_sy, ins);
                                if (ins >> 61) != 0 {
                                    emit_alu_nops(&mut cf);
                                }
                            }
                            emit_instr_sync(&mut cf, &mut need_sy, cov_gpr(dst, it, qf, DataType::F32, false, false));
                            emit_alu_nops(&mut cf);
                            if is_rem {
                                emit_instr_sync(&mut cf, &mut need_sy, cat2(Cat2Op::MulU24, qf, MultiSrc::Gpr(dst), MultiSrc::Gpr(b)));
                                emit_alu_nops(&mut cf);
                                emit_instr_sync(&mut cf, &mut need_sy, cat2(Cat2Op::SubU, dst, MultiSrc::Gpr(a), MultiSrc::Gpr(qf)));
                                emit_alu_nops(&mut cf);
                            }
                            ra.free_reg(af);
                            ra.free_reg(bf);
                            ra.free_reg(qf);
                        }
                        OP_FREM | OP_FMOD => {
                            let qf = ra.alloc_scalar()?;
                            let scratch_base = ra.highest_live();
                            let mut alu = AluLowerer::new(scratch_base, ra.limit);
                            ra.max_reg_used = ra.max_reg_used.max(scratch_base.saturating_add(4).min(ra.limit));
                            alu.fdiv(qf, a, b);
                            alu.floor(qf, qf);
                            alu.flush_ss();
                            for ins in alu.code {
                                emit_instr_sync(&mut cf, &mut need_sy, ins);
                                if (ins >> 61) != 0 {
                                    emit_alu_nops(&mut cf);
                                }
                            }
                            emit_instr_sync(&mut cf, &mut need_sy, cat2(Cat2Op::MulF, qf, MultiSrc::Gpr(qf), MultiSrc::Gpr(b)));
                            emit_alu_nops(&mut cf);
                            emit_instr_sync(
                                &mut cf,
                                &mut need_sy,
                                cat2_full(Cat2ExtOp::AddF, dst, false, false, false, None, MultiSrc::Gpr(a), SrcMod::None, MultiSrc::Gpr(qf), SrcMod::Neg),
                            );
                            emit_alu_nops(&mut cf);
                            ra.free_reg(qf);
                        }
                        _ => {
                            let ins = match inst.opcode {
                                OP_IADD => cat2(Cat2Op::AddU, dst, MultiSrc::Gpr(a), MultiSrc::Gpr(b)),
                                OP_ISUB => cat2(Cat2Op::SubU, dst, MultiSrc::Gpr(a), MultiSrc::Gpr(b)),
                                OP_IMUL => cat2(Cat2Op::MulU24, dst, MultiSrc::Gpr(a), MultiSrc::Gpr(b)),
                                OP_FADD => cat2(Cat2Op::AddF, dst, MultiSrc::Gpr(a), MultiSrc::Gpr(b)),
                                OP_FSUB => cat2_full(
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
                                ),
                                OP_FMUL => cat2(Cat2Op::MulF, dst, MultiSrc::Gpr(a), MultiSrc::Gpr(b)),
                                OP_BITWISE_AND => cat2(Cat2Op::AndB, dst, MultiSrc::Gpr(a), MultiSrc::Gpr(b)),
                                OP_BITWISE_OR => cat2(Cat2Op::OrB, dst, MultiSrc::Gpr(a), MultiSrc::Gpr(b)),
                                OP_BITWISE_XOR => cat2(Cat2Op::XorB, dst, MultiSrc::Gpr(a), MultiSrc::Gpr(b)),
                                OP_SHIFT_LEFT_LOGICAL => {
                                    cat2(Cat2Op::ShlB, dst, MultiSrc::Gpr(a), MultiSrc::Gpr(b))
                                }
                                OP_SHIFT_RIGHT_LOGICAL => {
                                    cat2(Cat2Op::ShrB, dst, MultiSrc::Gpr(a), MultiSrc::Gpr(b))
                                }
                                OP_SHIFT_RIGHT_ARITH => {
                                    cat2(Cat2Op::AshrB, dst, MultiSrc::Gpr(a), MultiSrc::Gpr(b))
                                }
                                _ => unreachable!(),
                            };
                            emit_instr_sync(&mut cf, &mut need_sy, ins);
                            emit_alu_nops(&mut cf);
                        }
                    }
                    vals.insert(res_id, Val::Scalar(dst));
                }
                OP_CONVERT_U_TO_F | OP_CONVERT_S_TO_F | OP_CONVERT_F_TO_U | OP_CONVERT_F_TO_S
                    if ops.len() >= 3 =>
                {
                    let res_id = ops[1];
                    let s = materialize_val(ops[2], &module, &mut vals, &mut ra, &mut cf, &mut need_sy)?
                        .as_scalar()?;
                    let dst = ra.alloc_scalar()?;
                    let (st, dt) = match inst.opcode {
                        OP_CONVERT_U_TO_F => (DataType::U32, DataType::F32),
                        OP_CONVERT_S_TO_F => (DataType::S32, DataType::F32),
                        OP_CONVERT_F_TO_U => (DataType::F32, DataType::U32),
                        OP_CONVERT_F_TO_S => (DataType::F32, DataType::S32),
                        _ => unreachable!(),
                    };
                    emit_instr_sync(&mut cf, &mut need_sy, cov_gpr(dst, dt, s, st, false, false));
                    emit_alu_nops(&mut cf);
                    vals.insert(res_id, Val::Scalar(dst));
                }
                OP_IEQUAL | OP_INOT_EQUAL | OP_ULESS_THAN | OP_UGREATER_THAN
                | OP_ULESS_THAN_EQUAL | OP_UGREATER_THAN_EQUAL | OP_SLESS_THAN | OP_SGREATER_THAN
                | OP_SLESS_THAN_EQUAL | OP_SGREATER_THAN_EQUAL | OP_FORD_EQUAL
                | OP_FORD_NOT_EQUAL | OP_FORD_LESS_THAN | OP_FORD_GREATER_THAN
                | OP_FORD_LESS_THAN_EQUAL | OP_FORD_GREATER_THAN_EQUAL
                    if ops.len() >= 4 =>
                {
                    let res_id = ops[1];
                    let lv = materialize_val(ops[2], &module, &mut vals, &mut ra, &mut cf, &mut need_sy)?;
                    let rv = materialize_val(ops[3], &module, &mut vals, &mut ra, &mut cf, &mut need_sy)?;
                    let lvec = lv.as_vec();
                    let rvec = rv.as_vec();
                    let is_scalar = matches!(lv, Val::Scalar(_)) && matches!(rv, Val::Scalar(_));
                    let n = lvec.len().max(rvec.len());
                    let dst = if is_scalar {
                        vec![ra.alloc_scalar()?]
                    } else {
                        ra.alloc_vec(n)?
                    };
                    let (ext_op, cond) = match inst.opcode {
                        OP_IEQUAL => (Cat2ExtOp::CmpsU, CmpCond::Eq),
                        OP_INOT_EQUAL => (Cat2ExtOp::CmpsU, CmpCond::Ne),
                        OP_ULESS_THAN => (Cat2ExtOp::CmpsU, CmpCond::Lt),
                        OP_UGREATER_THAN => (Cat2ExtOp::CmpsU, CmpCond::Gt),
                        OP_ULESS_THAN_EQUAL => (Cat2ExtOp::CmpsU, CmpCond::Le),
                        OP_UGREATER_THAN_EQUAL => (Cat2ExtOp::CmpsU, CmpCond::Ge),
                        OP_SLESS_THAN => (Cat2ExtOp::CmpsS, CmpCond::Lt),
                        OP_SGREATER_THAN => (Cat2ExtOp::CmpsS, CmpCond::Gt),
                        OP_SLESS_THAN_EQUAL => (Cat2ExtOp::CmpsS, CmpCond::Le),
                        OP_SGREATER_THAN_EQUAL => (Cat2ExtOp::CmpsS, CmpCond::Ge),
                        OP_FORD_EQUAL => (Cat2ExtOp::CmpsF, CmpCond::Eq),
                        OP_FORD_NOT_EQUAL => (Cat2ExtOp::CmpsF, CmpCond::Ne),
                        OP_FORD_LESS_THAN => (Cat2ExtOp::CmpsF, CmpCond::Lt),
                        OP_FORD_GREATER_THAN => (Cat2ExtOp::CmpsF, CmpCond::Gt),
                        OP_FORD_LESS_THAN_EQUAL => (Cat2ExtOp::CmpsF, CmpCond::Le),
                        OP_FORD_GREATER_THAN_EQUAL => (Cat2ExtOp::CmpsF, CmpCond::Ge),
                        _ => unreachable!(),
                    };
                    for i in 0..n {
                        let lhs = lvec[i.min(lvec.len() - 1)];
                        let rhs = rvec[i.min(rvec.len() - 1)];
                        emit_instr_sync(
                            &mut cf,
                            &mut need_sy,
                            cat2_full(
                                ext_op,
                                dst[i],
                                false,
                                false,
                                false,
                                Some(cond),
                                MultiSrc::Gpr(lhs),
                                SrcMod::None,
                                MultiSrc::Gpr(rhs),
                                SrcMod::None,
                            ),
                        );
                    }
                    emit_alu_nops(&mut cf);
                    vals.insert(
                        res_id,
                        if is_scalar {
                            Val::Scalar(dst[0])
                        } else {
                            Val::Vec(dst)
                        },
                    );
                }
                OP_SELECT if ops.len() >= 5 => {
                    let res_id = ops[1];
                    let cv = materialize_val(ops[2], &module, &mut vals, &mut ra, &mut cf, &mut need_sy)?;
                    let cvec = cv.as_vec();
                    let tv = materialize_val(ops[3], &module, &mut vals, &mut ra, &mut cf, &mut need_sy)?;
                    let fv = materialize_val(ops[4], &module, &mut vals, &mut ra, &mut cf, &mut need_sy)?;
                    let tvec = tv.as_vec();
                    let fvec = fv.as_vec();
                    let is_scalar = matches!(tv, Val::Scalar(_)) && matches!(fv, Val::Scalar(_));
                    let n = tvec.len().max(fvec.len());
                    let dst = if is_scalar {
                        vec![ra.alloc_scalar()?]
                    } else {
                        ra.alloc_vec(n)?
                    };
                    for c in 0..n {
                        let cr = cvec[c.min(cvec.len() - 1)];
                        let tr = tvec[c.min(tvec.len() - 1)];
                        let fr = fvec[c.min(fvec.len() - 1)];
                        emit_instr_sync(
                            &mut cf,
                            &mut need_sy,
                            sel_b32(dst[c], Cat3Src::Gpr(tr), cr, Cat3Src::Gpr(fr)),
                        );
                    }
                    emit_alu_nops(&mut cf);
                    vals.insert(
                        res_id,
                        if is_scalar {
                            Val::Scalar(dst[0])
                        } else {
                            Val::Vec(dst)
                        },
                    );
                }
                OP_DOT if ops.len() >= 4 => {
                    let res_id = ops[1];
                    let a_val = materialize_val(ops[2], &module, &mut vals, &mut ra, &mut cf, &mut need_sy)?;
                    let b_val = materialize_val(ops[3], &module, &mut vals, &mut ra, &mut cf, &mut need_sy)?;
                    let alen = a_val.as_vec().len();
                    let av = a_val.as_vec4();
                    let bv = b_val.as_vec4();
                    let dst = ra.alloc_scalar()?;
                    let scratch_base = ra.highest_live();
                    let mut alu = AluLowerer::new(scratch_base, ra.limit);
                    ra.max_reg_used = ra.max_reg_used.max(scratch_base.saturating_add(8).min(ra.limit));
                    match alen {
                        2 => alu.dot2(dst, [av[0], av[1]], [bv[0], bv[1]]),
                        3 => alu.dot3(dst, [av[0], av[1], av[2]], [bv[0], bv[1], bv[2]]),
                        4 => alu.dot4(
                            dst,
                            [av[0], av[1], av[2], av[3]],
                            [bv[0], bv[1], bv[2], bv[3]],
                        ),
                        _ => alu.fmul(dst, av[0], bv[0]),
                    }
                    for ins in alu.code {
                        emit_instr_sync(&mut cf, &mut need_sy, ins);
                        if (ins >> 61) != 0 {
                            cf.emit_raw(nop_rpt(2));
                        }
                    }
                    vals.insert(res_id, Val::Scalar(dst));
                }
                OP_FNEGATE if ops.len() >= 3 => {
                    let res_id = ops[1];
                    let a = materialize_val(ops[2], &module, &mut vals, &mut ra, &mut cf, &mut need_sy)?;
                    let av = a.as_vec();
                    let is_scalar = matches!(a, Val::Scalar(_));
                    let dst = if is_scalar {
                        vec![ra.alloc_scalar()?]
                    } else {
                        ra.alloc_vec(av.len())?
                    };
                    for i in 0..dst.len() {
                        emit_instr_sync(
                            &mut cf,
                            &mut need_sy,
                            cat2_full(
                                Cat2ExtOp::AbsNegF,
                                dst[i],
                                false,
                                false,
                                false,
                                None,
                                MultiSrc::Gpr(av[i]),
                                SrcMod::Neg,
                                MultiSrc::Gpr(0),
                                SrcMod::None,
                            ),
                        );
                    }
                    emit_alu_nops(&mut cf);
                    vals.insert(
                        res_id,
                        if is_scalar { Val::Scalar(dst[0]) } else { Val::Vec(dst) },
                    );
                }
                OP_VECTOR_TIMES_SCALAR if ops.len() >= 4 => {
                    let res_id = ops[1];
                    let vv = materialize_val(ops[2], &module, &mut vals, &mut ra, &mut cf, &mut need_sy)?
                        .as_vec();
                    let s = materialize_val(ops[3], &module, &mut vals, &mut ra, &mut cf, &mut need_sy)?
                        .as_scalar()?;
                    let dst = ra.alloc_vec(vv.len())?;
                    for i in 0..vv.len() {
                        emit_instr_sync(
                            &mut cf,
                            &mut need_sy,
                            cat2(Cat2Op::MulF, dst[i], MultiSrc::Gpr(vv[i]), MultiSrc::Gpr(s)),
                        );
                    }
                    emit_alu_nops(&mut cf);
                    vals.insert(res_id, Val::Vec(dst));
                }
                OP_EXT_INST if ops.len() >= 4 => {
                    let res = emit_glsl450(
                        ops[3],
                        &ops[4..],
                        &module,
                        &mut vals,
                        &mut ra,
                        &mut cf,
                        &mut need_sy,
                    )?;
                    vals.insert(ops[1], res);
                }
                OP_BRANCH if !ops.is_empty() => {
                    let target = ops[0];
                    emit_edge_phi_copies(
                        label_id,
                        target,
                        &raw_phis,
                        &module,
                        &mut vals,
                        &mut ra,
                        &mut cf,
                        &mut need_sy,
                        phi_scratch_reg,
                    )?;
                    if let Some(&next_is_true) = pred_arm1.get(&label_id) {
                        cf.emit_raw(if next_is_true { predt() } else { predf() });
                    } else if pred_arm2.contains(&label_id) {
                        cf.emit_raw(prede());
                    } else {
                        let next_rpo = rpo.get(blk_idx + 1).copied();
                        if next_rpo != Some(target) {
                            cf.emit_jump(target);
                        }
                    }
                }
                OP_BRANCH_CONDITIONAL if ops.len() >= 3 => {
                    let cond_r =
                        materialize_val(ops[0], &module, &mut vals, &mut ra, &mut cf, &mut need_sy)?
                            .as_scalar()?;
                    let true_lbl = ops[1];
                    let false_lbl = ops[2];
                    emit_set_pred_p0x(&mut cf, &mut need_sy, cond_r);
                    if let Some(&first_is_true) = pred_hdr.get(&label_id) {
                        cf.emit_raw(if first_is_true { predt() } else { predf() });
                    } else {
                    let true_has_phi = raw_phis.contains_key(&true_lbl);
                    let false_has_phi = raw_phis.contains_key(&false_lbl);
                    if !true_has_phi && !false_has_phi {
                        cf.emit_branch_cond(0, true, true_lbl);
                        let next_rpo = rpo.get(blk_idx + 1).copied();
                        if next_rpo != Some(false_lbl) {
                            cf.emit_jump(false_lbl);
                        }
                    } else {
                        let synth_false = 0x8000_0000u32 | (blk_idx as u32);
                        cf.emit_branch_cond(0, false, synth_false);
                        emit_edge_phi_copies(
                            label_id,
                            true_lbl,
                            &raw_phis,
                            &module,
                            &mut vals,
                            &mut ra,
                            &mut cf,
                            &mut need_sy,
                            phi_scratch_reg,
                        )?;
                        cf.emit_jump(true_lbl);
                        cf.mark_label(synth_false);
                        let sf_pc = cf.code.len();
                        emit_edge_phi_copies(
                            label_id,
                            false_lbl,
                            &raw_phis,
                            &module,
                            &mut vals,
                            &mut ra,
                            &mut cf,
                            &mut need_sy,
                            phi_scratch_reg,
                        )?;
                        let next_rpo = rpo.get(blk_idx + 1).copied();
                        if next_rpo != Some(false_lbl) {
                            cf.emit_jump(false_lbl);
                        }
                        if sf_pc < cf.code.len() {
                            cf.code[sf_pc] = with_jp(cf.code[sf_pc]);
                        }
                    }
                    }
                }
                OP_RETURN => {
                    if need_sy {
                        cf.emit_raw(with_sy(nop()));
                        need_sy = false;
                    }
                    if blk_idx + 1 != rpo.len() {
                        cf.emit_jump(0x7FFF_FFFF);
                    }
                }
                _ => {}
            }
            if let Some(dead_ids) = reclaim_schedule.get(&(blk_idx, inst_idx)) {
                reclaim_dead_ids(dead_ids, &mut vals, &mut private_vals, &mut ptrs, &mut ra);
            }
            if ra.free_count() < 168 {
                evict_cached_consts(&module, &mut vals, &mut private_vals, &mut ptrs, &mut ra);
            }
            ra.gc_unreferenced(phi_scratch_reg, &vals, &private_vals, &ptrs);
        }

        if need_sy {
            cf.emit_raw(with_sy(nop()));
            need_sy = false;
        }
        // Never leak cached constants initialized inside a branch arm into sibling/merge blocks.
        evict_cached_consts(&module, &mut vals, &mut private_vals, &mut ptrs, &mut ra);
        ra.gc_unreferenced(phi_scratch_reg, &vals, &private_vals, &ptrs);

        if merge_labels.contains(&label_id) {
            if blk_start_pc < cf.code.len() {
                cf.code[blk_start_pc] = with_jp(cf.code[blk_start_pc]);
            } else {
                cf.emit_raw(with_jp(nop()));
            }
        }
    }

    cf.mark_label(0x7FFF_FFFF);
    let epi_pc = cf.code.len();
    if need_sy {
        cf.emit_raw(with_sy(nop()));
    }
    cf.emit_raw(with_ss(nop()));
    if epi_pc < cf.code.len() {
        cf.code[epi_pc] = with_jp(cf.code[epi_pc]);
    }
    cf.emit_raw(end());
    cf.patch_all_branches()?;

    while cf.code.len() % 4 != 0 {
        cf.emit_raw(nop());
    }

    if let Err(errs) = validate_program(&cf.code) {
        return Err(format!("ir3 compute validation failed: {}", errs.join("; ")));
    }

    let full_regs = (((ra.max_reg_used as u32) + 3) / 4).max(4).min(48);

    Ok(CompiledComputeShader {
        code: cf.code,
        local_size,
        full_regs,
        constlen_vec4: CONST_TOTAL_VEC4,
        uses_wg_ids,
        max_ssbo_binding,
    })
}

fn emit_ssbo_addr(
    cf: &mut ControlFlowEmitter,
    need_sy: &mut bool,
    binding: u32,
    idx_reg: u8,
) {
    let c_lo = (binding * 4) as u16;
    let c_hi = (binding * 4 + 1) as u16;
    // r0.z (2) = idx * 4
    emit_instr_sync(
        cf,
        need_sy,
        cat2(Cat2Op::ShlB, 2, MultiSrc::Gpr(idx_reg), MultiSrc::Imm11(2)),
    );
    emit_alu_nops(cf);
    // r0.x (0) = c[binding].x + byte_off; r0.y (1) = c[binding].y
    emit_instr_sync(
        cf,
        need_sy,
        cat2(Cat2Op::AddU, 0, MultiSrc::Const(c_lo), MultiSrc::Gpr(2)),
    );
    emit_instr_sync(cf, need_sy, mov_u32_const(1, c_hi));
    emit_alu_nops(cf);
}

fn emit_compute_builtin_comp(
    builtin: u32,
    comp: u32,
    local_size: [u32; 3],
    ra: &mut RegAlloc,
    cf: &mut ControlFlowEmitter,
    need_sy: &mut bool,
    uses_wg_ids: &mut bool,
) -> Result<u8, String> {
    match builtin {
        BUILTIN_LOCAL_INVOCATION_ID => Ok(4 + (comp.min(2) as u8)),
        BUILTIN_LOCAL_INVOCATION_INDEX => Ok(7),
        BUILTIN_SUBGROUP_SIZE | BUILTIN_SUBGROUP_MAX_SIZE => {
            let dst = ra.alloc_scalar()?;
            emit_instr_sync(cf, need_sy, mov_u32_imm(dst, 64));
            emit_alu_nops(cf);
            Ok(dst)
        }
        BUILTIN_NUM_SUBGROUPS | BUILTIN_NUM_ENQUEUED_SUBGROUPS => {
            let total = local_size[0].saturating_mul(local_size[1]).saturating_mul(local_size[2]);
            let num_sg = ((total + 63) / 64).max(1);
            let dst = ra.alloc_scalar()?;
            emit_instr_sync(cf, need_sy, mov_u32_imm(dst, num_sg));
            emit_alu_nops(cf);
            Ok(dst)
        }
        BUILTIN_SUBGROUP_ID => {
            let dst = ra.alloc_scalar()?;
            emit_instr_sync(
                cf,
                need_sy,
                cat2(Cat2Op::ShrB, dst, MultiSrc::Gpr(7), MultiSrc::Imm11(6)),
            );
            emit_alu_nops(cf);
            Ok(dst)
        }
        BUILTIN_SUBGROUP_LOCAL_INVOCATION_ID => {
            let dst = ra.alloc_scalar()?;
            emit_instr_sync(
                cf,
                need_sy,
                cat2(Cat2Op::AndB, dst, MultiSrc::Gpr(7), MultiSrc::Imm11(63)),
            );
            emit_alu_nops(cf);
            Ok(dst)
        }
        BUILTIN_WORKGROUP_ID => {
            *uses_wg_ids = true;
            let dst = ra.alloc_scalar()?;
            let sreg = regid(GPR_WGID, comp.min(2)) as u8;
            emit_instr_sync(cf, need_sy, mov_u32_gpr(dst, sreg));
            emit_alu_nops(cf);
            Ok(dst)
        }
        BUILTIN_WORKGROUP_SIZE => {
            let dst = ra.alloc_scalar()?;
            emit_instr_sync(cf, need_sy, mov_u32_imm(dst, local_size[comp.min(2) as usize]));
            emit_alu_nops(cf);
            Ok(dst)
        }
        BUILTIN_GLOBAL_INVOCATION_ID => {
            *uses_wg_ids = true;
            let c = comp.min(2);
            let ls = local_size[c as usize];
            let local_r = 4 + (c as u8);
            let wg_sreg = regid(GPR_WGID, c) as u8;
            let tmp = ra.alloc_scalar()?;
            let dst = ra.alloc_scalar()?;
            if ls <= 1023 {
                emit_instr_sync(
                    cf,
                    need_sy,
                    cat2(
                        Cat2Op::MulU24,
                        tmp,
                        MultiSrc::Gpr(wg_sreg),
                        MultiSrc::Imm11(ls as i16),
                    ),
                );
            } else {
                let ls_r = ra.alloc_scalar()?;
                emit_instr_sync(cf, need_sy, mov_u32_imm(ls_r, ls));
                emit_alu_nops(cf);
                emit_instr_sync(
                    cf,
                    need_sy,
                    cat2(Cat2Op::MulU24, tmp, MultiSrc::Gpr(wg_sreg), MultiSrc::Gpr(ls_r)),
                );
            }
            emit_alu_nops(cf);
            emit_instr_sync(
                cf,
                need_sy,
                cat2(Cat2Op::AddU, dst, MultiSrc::Gpr(tmp), MultiSrc::Gpr(local_r)),
            );
            emit_alu_nops(cf);
            Ok(dst)
        }
        _ => Err(format!("unsupported compute BuiltIn {builtin}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_shaders::{
        build_spirv_control_flow_cs, build_spirv_discard_depth_fs, build_spirv_vkcube_vs,
    };

    #[test]
    fn test_compile_vkcube_vs_full_pipeline() {
        let spv = build_spirv_vkcube_vs();
        let compiled = compile_graphics(&spv).expect("compile vkcube VS");
        assert_eq!(compiled.stage, GraphicsStage::Vertex);
        assert_eq!(compiled.vfd_inputs.len(), 3);
        assert_eq!(compiled.vfd_inputs[0].location, 0);
        assert_eq!(compiled.vfd_inputs[0].gpr_base, 0);
        assert_eq!(compiled.vfd_inputs[1].location, 1);
        assert_eq!(compiled.vfd_inputs[1].gpr_base, 1);
        assert_eq!(compiled.vfd_inputs[2].location, 2);
        assert_eq!(compiled.vfd_inputs[2].gpr_base, 2);
        assert!(compiled.constlen_vec4 >= 4);
        assert_eq!(compiled.code.len() % 16, 0);
        assert!(validate_program(&compiled.code).is_ok());
    }

    #[test]
    fn test_compile_discard_depth_fs_full_pipeline() {
        let spv = build_spirv_discard_depth_fs();
        let compiled = compile_graphics(&spv).expect("compile discard FS");
        assert_eq!(compiled.stage, GraphicsStage::Fragment);
        assert!(compiled.num_varyings_scalar >= 2);
        assert_eq!(compiled.code.len() % 16, 0);
        assert!(validate_program(&compiled.code).is_ok());
    }

    #[test]
    fn test_compile_control_flow_cs_full_pipeline() {
        let spv = build_spirv_control_flow_cs(64);
        let compiled = compile_compute(&spv).expect("compile control-flow CS");
        assert_eq!(compiled.local_size, [64, 1, 1]);
        assert!(compiled.uses_wg_ids);
        assert_eq!(compiled.code.len() % 4, 0);
        assert!(validate_program(&compiled.code).is_ok());
    }

    #[test]
    fn test_inline_function_call_and_subgroup_builtin_cs() {
        let mut w: Vec<u32> = vec![
            0x0723_0203, 0x0001_0300, 0, 40, 0,
            (2 << 16) | 17, 1, // OpCapability Shader
            (3 << 16) | 14, 0, 1, // OpMemoryModel Logical GLSL450
            (6 << 16) | 15, 5, 4, 0x6e69_616d, 0, 10, // OpEntryPoint GLCompute %4 "main" %10
            (6 << 16) | 16, 4, 17, 64, 1, 1, // OpExecutionMode %4 LocalSize 64 1 1
            (4 << 16) | 71, 10, 11, 41, // OpDecorate %10 BuiltIn SubgroupLocalInvocationId (41)
            (2 << 16) | 19, 1, // %1 = OpTypeVoid
            (3 << 16) | 33, 2, 1, // %2 = OpTypeFunction %1
            (4 << 16) | 21, 5, 32, 0, // %5 = OpTypeInt 32 0 (u32)
            (4 << 16) | 33, 6, 5, 5, // %6 = OpTypeFunction %5 %5
            (4 << 16) | 32, 9, 1, 5, // %9 = OpTypePointer Input %5
            (4 << 16) | 59, 9, 10, 1, // %10 = OpVariable %9 Input
            (4 << 16) | 43, 5, 11, 1, // %11 = OpConstant %5 1
            // Helper %20(u32 %21) -> u32 { return %21 + 1; }
            (5 << 16) | 54, 5, 20, 0, 6, // OpFunction %5 %20 None %6
            (3 << 16) | 55, 5, 21, // %21 = OpFunctionParameter %5
            (2 << 16) | 248, 22, // %22 = OpLabel
            (5 << 16) | 128, 5, 23, 21, 11, // %23 = OpIAdd %5 %21 %11
            (2 << 16) | 254, 23, // OpReturnValue %23
            (1 << 16) | 56, // OpFunctionEnd
            // Entry %4()
            (5 << 16) | 54, 1, 4, 0, 2, // OpFunction %1 %4 None %2
            (2 << 16) | 248, 30, // %30 = OpLabel
            (4 << 16) | 61, 5, 31, 10, // %31 = OpLoad %5 %10
            (5 << 16) | 57, 5, 32, 20, 31, // %32 = OpFunctionCall %5 %20 %31
            (1 << 16) | 253, // OpReturn
            (1 << 16) | 56, // OpFunctionEnd
        ];
        let _ = &mut w;
        let compiled = compile_compute(&w).expect("compile CS with OpFunctionCall + BuiltIn 41");
        assert_eq!(compiled.local_size, [64, 1, 1]);
        assert!(validate_program(&compiled.code).is_ok());
    }
}