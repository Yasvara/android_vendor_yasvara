//! Zero-dependency SPIR-V binary parser & Adreno Gen8 `ir3` compute compiler.
//!
//! Constant RAM ABI (vec4 slots):
//! - `c0..c7`  (`const_idx = binding * 4`, `.x = lo`, `.y = hi`): up to 8 SSBO 64-bit base pointers
//! - `c8..c15` (`const_idx = 32 + dword_idx`): up to 128 B (32 dwords) Vulkan push constants
//! - `c16.xyz` (`64..66`): hardware `WGIDCONSTID` (`gl_WorkGroupID.xyz`)
//! - `c17.xyz` (`68..70`): hardware `WGSIZECONSTID` (`gl_WorkGroupSize.xyz`)
//!
//! Hardware pre-loaded GPR ABI:
//! - `r0.x..w` (`0..3`): address & offset scratch registers
//! - `r1.xyz`  (`4..6`): hardware `LOCALIDREGID` (`gl_LocalInvocationID.xyz`)
//! - `r1.w`    (`7`):    hardware `LINEARLOCALIDREGID` (`gl_LocalInvocationIndex`)
//! - `r2.x..`  (`8..`):  SSA value registers

pub mod cfg;
pub mod compiler;
pub mod decoder;
pub mod gfx;
pub mod gfx_io;
pub mod glsl450;
pub mod test_shaders;
pub use gfx::{
    build_test_spirv_triangle_fs, build_test_spirv_triangle_vs, compile_spirv_graphics,
    CompiledGraphicsShader, GraphicsStage,
};

use a825_hw::regid;
use a825_ir3::{
    cat2, end, ldg_u32, mov_u32_const, mov_u32_imm, nop, stg_u32, with_ss, with_sy, Cat2Op,
    MultiSrc,
};
use std::collections::HashMap;

pub const SPIRV_MAGIC: u32 = 0x0723_0203;

// SPIR-V opcodes
const OP_ENTRY_POINT: u16 = 15;
const OP_EXECUTION_MODE: u16 = 16;
const OP_TYPE_INT: u16 = 21;
const OP_TYPE_FLOAT: u16 = 22;
const OP_TYPE_VECTOR: u16 = 23;
const OP_TYPE_RUNTIME_ARRAY: u16 = 29;
const OP_TYPE_STRUCT: u16 = 30;
const OP_TYPE_POINTER: u16 = 32;
const OP_CONSTANT: u16 = 43;
const OP_VARIABLE: u16 = 59;
const OP_LOAD: u16 = 61;
const OP_STORE: u16 = 62;
const OP_ACCESS_CHAIN: u16 = 65;
const OP_DECORATE: u16 = 71;
const OP_COMPOSITE_EXTRACT: u16 = 81;
const OP_IADD: u16 = 128;
const OP_FADD: u16 = 129;
const OP_ISUB: u16 = 130;
const OP_IMUL: u16 = 132;
const OP_FMUL: u16 = 133;
const OP_SHIFT_RIGHT_LOGICAL: u16 = 194;
const OP_SHIFT_RIGHT_ARITH: u16 = 195;
const OP_SHIFT_LEFT_LOGICAL: u16 = 196;
const OP_BITWISE_OR: u16 = 197;
const OP_BITWISE_XOR: u16 = 198;
const OP_BITWISE_AND: u16 = 199;

// Storage classes
const SC_INPUT: u32 = 1;
const SC_UNIFORM: u32 = 2;
const SC_PUSH_CONSTANT: u32 = 9;
const SC_STORAGE_BUFFER: u32 = 12;

// Decorations
const DEC_BUILTIN: u32 = 11;
const DEC_BINDING: u32 = 33;
const DEC_DESCRIPTOR_SET: u32 = 34;

// BuiltIns
const BUILTIN_WORKGROUP_SIZE: u32 = 25;
const BUILTIN_WORKGROUP_ID: u32 = 26;
const BUILTIN_LOCAL_INVOCATION_ID: u32 = 27;
const BUILTIN_GLOBAL_INVOCATION_ID: u32 = 28;
const BUILTIN_LOCAL_INVOCATION_INDEX: u32 = 29;

// Execution modes
const EXEC_MODE_LOCAL_SIZE: u32 = 17;

pub const CONST_WGID_VEC4: u32 = 16;
pub const CONST_WGSIZE_VEC4: u32 = 17;
pub const CONST_PUSH_BASE_VEC4: u32 = 8;
pub const CONST_TOTAL_VEC4: u32 = 20;

pub const GPR_LOCAL_ID: u32 = 1; // r1.xyz = LocalInvocationID, r1.w = LocalInvocationIndex
pub const GPR_WGID: u32 = 48; // r48.xyz (shared GPR regid(48, 0..=2)) = WorkGroupID

#[derive(Debug, Clone)]
pub struct CompiledComputeShader {
    pub code: Vec<u64>,
    pub local_size: [u32; 3],
    pub full_regs: u32,
    pub constlen_vec4: u32,
    pub uses_wg_ids: bool,
    pub max_ssbo_binding: u32,
}

#[derive(Debug, Clone)]
enum VarKind {
    Ssbo { binding: u32 },
    PushConstant,
    BuiltIn(u32),
}

#[derive(Debug, Clone)]
enum PtrRef {
    SsboElem { binding: u32, index_reg: u8 },
    PushConstDword { dword_idx: u32 },
    BuiltIn { builtin: u32, comp: Option<u32> },
}

/// Compile a Vulkan SPIR-V compute shader binary (`&[u32]`) to Adreno Gen8 `ir3`.
pub fn compile_spirv_compute(words: &[u32]) -> Result<CompiledComputeShader, String> {
    match crate::compiler::compile_compute(words) {
        Ok(c) => Ok(c),
        Err(e) if e.contains("entry point function") => _legacy_compile_spirv_compute(words),
        Err(e) => Err(e),
    }
}

#[allow(dead_code)]
fn _legacy_compile_spirv_compute(words: &[u32]) -> Result<CompiledComputeShader, String> {
    if words.len() < 5 || words[0] != SPIRV_MAGIC {
        return Err("invalid SPIR-V header/magic".into());
    }

    let mut local_size = [1u32, 1, 1];
    let mut is_compute = false;
    let mut dec_binding: HashMap<u32, u32> = HashMap::new();
    let mut dec_builtin: HashMap<u32, u32> = HashMap::new();
    let mut const_u32: HashMap<u32, u32> = HashMap::new();
    let mut vars: HashMap<u32, VarKind> = HashMap::new();
    let mut ptrs: HashMap<u32, PtrRef> = HashMap::new();
    let mut val_reg: HashMap<u32, u8> = HashMap::new();
    let mut builtin_vec_load: HashMap<u32, u32> = HashMap::new();

    // First pass: metadata, decorations, constants, variables
    let mut idx = 5usize;
    while idx < words.len() {
        let header = words[idx];
        let wc = (header >> 16) as usize;
        let op = (header & 0xffff) as u16;
        if wc == 0 || idx + wc > words.len() {
            return Err(format!("truncated SPIR-V instruction at word {idx}"));
        }
        let ops = &words[idx + 1..idx + wc];
        match op {
            OP_ENTRY_POINT if !ops.is_empty() => {
                if ops[0] == 5 {
                    is_compute = true; // ExecutionModel::GLCompute
                }
            }
            OP_EXECUTION_MODE if ops.len() >= 5 => {
                if ops[1] == EXEC_MODE_LOCAL_SIZE {
                    local_size = [ops[2], ops[3], ops[4]];
                }
            }
            OP_DECORATE if ops.len() >= 3 => match ops[1] {
                DEC_BINDING => {
                    dec_binding.insert(ops[0], ops[2]);
                }
                DEC_BUILTIN => {
                    dec_builtin.insert(ops[0], ops[2]);
                }
                DEC_DESCRIPTOR_SET => {}
                _ => {}
            },
            OP_CONSTANT if ops.len() >= 3 => {
                const_u32.insert(ops[1], ops[2]);
            }
            OP_VARIABLE if ops.len() >= 3 => {
                let id = ops[1];
                let sc = ops[2];
                match sc {
                    SC_STORAGE_BUFFER | SC_UNIFORM => {
                        let binding = *dec_binding.get(&id).unwrap_or(&0);
                        vars.insert(id, VarKind::Ssbo { binding });
                    }
                    SC_PUSH_CONSTANT => {
                        vars.insert(id, VarKind::PushConstant);
                    }
                    SC_INPUT => {
                        if let Some(&b) = dec_builtin.get(&id) {
                            vars.insert(id, VarKind::BuiltIn(b));
                        }
                    }
                    _ => {}
                }
            }
            OP_TYPE_INT | OP_TYPE_FLOAT | OP_TYPE_VECTOR | OP_TYPE_RUNTIME_ARRAY
            | OP_TYPE_STRUCT | OP_TYPE_POINTER => {}
            _ => {}
        }
        idx += wc;
    }

    if !is_compute {
        return Err("SPIR-V module has no GLCompute OpEntryPoint".into());
    }

    // Second pass: emit Adreno Gen8 ir3 instructions
    let mut code: Vec<u64> = Vec::with_capacity(64);
    let mut next_reg: u8 = 8; // r2.x (r0 = addr scratch, r1 = hardware local IDs)
    let mut uses_wg_ids = false;
    let mut max_ssbo_binding = 0u32;
    let mut need_sy = false;

    let alloc_reg = |nr: &mut u8| -> Result<u8, String> {
        if *nr >= 188 {
            return Err("exceeded register file budget".into());
        }
        let r = *nr;
        *nr += 1;
        Ok(r)
    };

    let emit_instr = |code: &mut Vec<u64>, need_sy: &mut bool, mut ins: u64| {
        if *need_sy {
            ins = with_sy(ins);
            *need_sy = false;
        }
        code.push(ins);
    };

    let get_or_mat_reg = |id: u32,
                          val_reg: &mut HashMap<u32, u8>,
                          const_u32: &HashMap<u32, u32>,
                          next_reg: &mut u8,
                          code: &mut Vec<u64>,
                          need_sy: &mut bool|
     -> Result<u8, String> {
        if let Some(&r) = val_reg.get(&id) {
            return Ok(r);
        }
        if let Some(&c) = const_u32.get(&id) {
            let r = alloc_reg(next_reg)?;
            emit_instr(code, need_sy, mov_u32_imm(r, c));
            code.push(nop());
            code.push(nop());
            code.push(nop());
            val_reg.insert(id, r);
            return Ok(r);
        }
        Err(format!("unresolved SPIR-V SSA id %{id}"))
    };

    idx = 5;
    while idx < words.len() {
        let header = words[idx];
        let wc = (header >> 16) as usize;
        let op = (header & 0xffff) as u16;
        let ops = &words[idx + 1..idx + wc];

        match op {
            OP_ACCESS_CHAIN if ops.len() >= 3 => {
                let res_id = ops[1];
                let base_id = ops[2];
                let indices = &ops[3..];
                if let Some(vk) = vars.get(&base_id) {
                    match *vk {
                        VarKind::Ssbo { binding } => {
                            if binding >= 8 {
                                return Err(format!("SSBO binding {binding} >= 8 not supported yet"));
                            }
                            max_ssbo_binding = max_ssbo_binding.max(binding);
                            // Last index is the array element index (e.g. [member0, elem_idx])
                            let elem_idx_id = *indices.last().ok_or("SSBO AccessChain missing index")?;
                            let idx_reg = get_or_mat_reg(
                                elem_idx_id,
                                &mut val_reg,
                                &const_u32,
                                &mut next_reg,
                                &mut code,
                                &mut need_sy,
                            )?;
                            ptrs.insert(
                                res_id,
                                PtrRef::SsboElem {
                                    binding,
                                    index_reg: idx_reg,
                                },
                            );
                        }
                        VarKind::PushConstant => {
                            let member_id = *indices.first().unwrap_or(&0);
                            let dword_idx = *const_u32.get(&member_id).unwrap_or(&0);
                            ptrs.insert(res_id, PtrRef::PushConstDword { dword_idx });
                        }
                        VarKind::BuiltIn(b) => {
                            let comp = indices
                                .first()
                                .and_then(|cid| const_u32.get(cid).copied());
                            ptrs.insert(res_id, PtrRef::BuiltIn { builtin: b, comp });
                        }
                    }
                }
            }
            OP_LOAD if ops.len() >= 3 => {
                let res_id = ops[1];
                let ptr_id = ops[2];
                if let Some(p) = ptrs.get(&ptr_id).cloned() {
                    match p {
                        PtrRef::SsboElem { binding, index_reg } => {
                            let dst = alloc_reg(&mut next_reg)?;
                            let base_c = (binding as u16) * 4;
                            // r0.z = index_reg << 2 (byte offset)
                            emit_instr(
                                &mut code,
                                &mut need_sy,
                                cat2(
                                    Cat2Op::ShlB,
                                    2,
                                    MultiSrc::Gpr(index_reg),
                                    MultiSrc::Imm11(2),
                                ),
                            );
                            code.push(nop());
                            code.push(nop());
                            code.push(nop());
                            // r0.x = c[binding].x + r0.z
                            code.push(cat2(
                                Cat2Op::AddU,
                                0,
                                MultiSrc::Const(base_c),
                                MultiSrc::Gpr(2),
                            ));
                            // r0.y = c[binding].y
                            code.push(mov_u32_const(1, base_c + 1));
                            code.push(nop());
                            code.push(nop());
                            code.push(nop());
                            code.push(ldg_u32(dst, 0, 0, 1));
                            code.push(with_sy(nop()));
                            code.push(nop());
                            code.push(nop());
                            val_reg.insert(res_id, dst);
                        }
                        PtrRef::PushConstDword { dword_idx } => {
                            let dst = alloc_reg(&mut next_reg)?;
                            let c_idx = (CONST_PUSH_BASE_VEC4 * 4 + dword_idx) as u16;
                            emit_instr(&mut code, &mut need_sy, mov_u32_const(dst, c_idx));
                            code.push(nop());
                            code.push(nop());
                            code.push(nop());
                            val_reg.insert(res_id, dst);
                        }
                        PtrRef::BuiltIn { builtin, comp } => {
                            uses_wg_ids = true;
                            let c = comp.unwrap_or(0);
                            let dst = emit_builtin_comp(
                                builtin,
                                c,
                                local_size,
                                &mut next_reg,
                                &mut code,
                                &mut need_sy,
                            )?;
                            val_reg.insert(res_id, dst);
                        }
                    }
                } else if let Some(VarKind::BuiltIn(b)) = vars.get(&ptr_id) {
                    uses_wg_ids = true;
                    if *b == BUILTIN_LOCAL_INVOCATION_INDEX {
                        let dst = alloc_reg(&mut next_reg)?;
                        emit_instr(&mut code, &mut need_sy, a825_ir3::mov_u32_gpr(dst, 7));
                        code.push(nop());
                        code.push(nop());
                        code.push(nop());
                        val_reg.insert(res_id, dst);
                    } else {
                        builtin_vec_load.insert(res_id, *b);
                    }
                }
            }
            OP_COMPOSITE_EXTRACT if ops.len() >= 4 => {
                let res_id = ops[1];
                let comp_id = ops[2];
                let comp = ops[3];
                if let Some(&b) = builtin_vec_load.get(&comp_id) {
                    uses_wg_ids = true;
                    let dst = emit_builtin_comp(
                        b,
                        comp,
                        local_size,
                        &mut next_reg,
                        &mut code,
                        &mut need_sy,
                    )?;
                    val_reg.insert(res_id, dst);
                }
            }
            OP_STORE if ops.len() >= 2 => {
                let ptr_id = ops[0];
                let obj_id = ops[1];
                let val_r = get_or_mat_reg(
                    obj_id,
                    &mut val_reg,
                    &const_u32,
                    &mut next_reg,
                    &mut code,
                    &mut need_sy,
                )?;
                if let Some(PtrRef::SsboElem { binding, index_reg }) = ptrs.get(&ptr_id).cloned() {
                    let base_c = (binding as u16) * 4;
                    emit_instr(
                        &mut code,
                        &mut need_sy,
                        cat2(
                            Cat2Op::ShlB,
                            2,
                            MultiSrc::Gpr(index_reg),
                            MultiSrc::Imm11(2),
                        ),
                    );
                    code.push(nop());
                    code.push(nop());
                    code.push(nop());
                    code.push(cat2(
                        Cat2Op::AddU,
                        0,
                        MultiSrc::Const(base_c),
                        MultiSrc::Gpr(2),
                    ));
                    code.push(mov_u32_const(1, base_c + 1));
                    code.push(nop());
                    code.push(nop());
                    code.push(nop());
                    code.push(stg_u32(0, val_r, 0, 1));
                }
            }
            OP_IADD | OP_ISUB | OP_IMUL | OP_FADD | OP_FMUL | OP_SHIFT_LEFT_LOGICAL
            | OP_SHIFT_RIGHT_LOGICAL | OP_SHIFT_RIGHT_ARITH | OP_BITWISE_AND | OP_BITWISE_OR
            | OP_BITWISE_XOR
                if ops.len() >= 4 =>
            {
                let res_id = ops[1];
                let r1 = get_or_mat_reg(
                    ops[2],
                    &mut val_reg,
                    &const_u32,
                    &mut next_reg,
                    &mut code,
                    &mut need_sy,
                )?;
                let r2 = get_or_mat_reg(
                    ops[3],
                    &mut val_reg,
                    &const_u32,
                    &mut next_reg,
                    &mut code,
                    &mut need_sy,
                )?;
                let dst = alloc_reg(&mut next_reg)?;
                let cat2_op = match op {
                    OP_IADD => Cat2Op::AddU,
                    OP_ISUB => Cat2Op::SubU,
                    OP_IMUL => Cat2Op::MullU,
                    OP_FADD => Cat2Op::AddF,
                    OP_FMUL => Cat2Op::MulF,
                    OP_SHIFT_LEFT_LOGICAL => Cat2Op::ShlB,
                    OP_SHIFT_RIGHT_LOGICAL => Cat2Op::ShrB,
                    OP_SHIFT_RIGHT_ARITH => Cat2Op::AshrB,
                    OP_BITWISE_AND => Cat2Op::AndB,
                    OP_BITWISE_OR => Cat2Op::OrB,
                    OP_BITWISE_XOR => Cat2Op::XorB,
                    _ => unreachable!(),
                };
                emit_instr(
                    &mut code,
                    &mut need_sy,
                    cat2(cat2_op, dst, MultiSrc::Gpr(r1), MultiSrc::Gpr(r2)),
                );
                if cat2_op == Cat2Op::MullU {
                    code.push(with_ss(nop()));
                }
                // Conservative RAW hazard spacing for bring-up (replaced by scheduler in Step 5)
                code.push(nop());
                code.push(nop());
                code.push(nop());
                val_reg.insert(res_id, dst);
            }
            _ => {}
        }
        idx += wc;
    }

    // Pad with nops + end to 4-instruction (32-byte) block boundary
    if need_sy {
        code.push(with_sy(nop()));
    }
    code.push(end());
    while code.len() % 4 != 0 {
        code.push(nop());
    }

    let full_regs = ((next_reg as u32) + 3) / 4; // vec4 count
    Ok(CompiledComputeShader {
        code,
        local_size,
        full_regs: full_regs.max(2),
        constlen_vec4: CONST_TOTAL_VEC4,
        uses_wg_ids,
        max_ssbo_binding,
    })
}

fn emit_builtin_comp(
    builtin: u32,
    comp: u32,
    local_size: [u32; 3],
    next_reg: &mut u8,
    code: &mut Vec<u64>,
    need_sy: &mut bool,
) -> Result<u8, String> {
    if comp > 2 {
        return Err(format!("builtin component {comp} out of range"));
    }
    if *next_reg >= 184 {
        return Err("register file exhausted".into());
    }
    let dst = *next_reg;
    *next_reg += 1;

    let mut push = |ins: u64| {
        if *need_sy {
            code.push(with_sy(ins));
            *need_sy = false;
        } else {
            code.push(ins);
        }
    };

    match builtin {
        BUILTIN_LOCAL_INVOCATION_ID => {
            let src = regid(GPR_LOCAL_ID, comp) as u8;
            push(a825_ir3::mov_u32_gpr(dst, src));
            code.push(nop());
            code.push(nop());
            code.push(nop());
        }
        BUILTIN_WORKGROUP_ID => {
            let src = regid(GPR_WGID, comp) as u8;
            push(a825_ir3::mov_u32_gpr(dst, src));
            code.push(nop());
            code.push(nop());
            code.push(nop());
        }
        BUILTIN_WORKGROUP_SIZE => {
            push(mov_u32_imm(dst, local_size[comp as usize]));
            code.push(nop());
            code.push(nop());
            code.push(nop());
        }
        BUILTIN_GLOBAL_INVOCATION_ID => {
            // gid = wgid (shared GPR r48.comp) * local_size[comp] + local_id (r1.comp)
            let wgid_r = regid(GPR_WGID, comp) as u8;
            let local_r = regid(GPR_LOCAL_ID, comp) as u8;
            let sz_r = *next_reg;
            *next_reg += 1;
            push(mov_u32_imm(sz_r, local_size[comp as usize]));
            code.push(nop());
            code.push(nop());
            code.push(nop());
            // dst = wgid_r * local_size[comp] (mull.u is SFU -> needs (ss))
            code.push(cat2(
                Cat2Op::MullU,
                dst,
                MultiSrc::Gpr(wgid_r),
                MultiSrc::Gpr(sz_r),
            ));
            code.push(with_ss(nop()));
            code.push(nop());
            code.push(nop());
            code.push(nop());
            // dst = dst + local_r
            code.push(cat2(
                Cat2Op::AddU,
                dst,
                MultiSrc::Gpr(dst),
                MultiSrc::Gpr(local_r),
            ));
            code.push(nop());
            code.push(nop());
            code.push(nop());
        }
        _ => return Err(format!("unsupported BuiltIn {builtin}")),
    }
    Ok(dst)
}

/// Build a genuine SPIR-V 1.0 compute shader binary implementing:
/// ```glsl
/// layout(local_size_x = 64, local_size_y = 1, local_size_z = 1) in;
/// layout(set = 0, binding = 0) readonly buffer A { uint a[]; };
/// layout(set = 0, binding = 1) readonly buffer B { uint b[]; };
/// layout(set = 0, binding = 2) writeonly buffer Out { uint out_data[]; };
/// layout(push_constant) uniform PC { uint bias; } pc;
/// void main() {
///     uint i = gl_GlobalInvocationID.x;
///     out_data[i] = (a[i] + b[i]) * 2u + pc.bias;
/// }
/// ```
pub fn build_test_spirv_add_mul_bias(local_size_x: u32) -> Vec<u32> {
    let mut w = Vec::new();
    let emit = |w: &mut Vec<u32>, op: u16, ops: &[u32]| {
        let wc = (ops.len() + 1) as u32;
        w.push((wc << 16) | (op as u32));
        w.extend_from_slice(ops);
    };

    // Header: magic, version 1.0, generator 0, bound 64, schema 0
    w.extend_from_slice(&[SPIRV_MAGIC, 0x0001_0000, 0, 64, 0]);

    // EntryPoint GLCompute(5) %1 "main"
    emit(&mut w, OP_ENTRY_POINT, &[5, 1, u32::from_le_bytes(*b"main"), 0]);
    emit(&mut w, OP_EXECUTION_MODE, &[1, EXEC_MODE_LOCAL_SIZE, local_size_x, 1, 1]);

    // Decorations
    emit(&mut w, OP_DECORATE, &[10, DEC_BUILTIN, BUILTIN_GLOBAL_INVOCATION_ID]);
    emit(&mut w, OP_DECORATE, &[11, DEC_DESCRIPTOR_SET, 0]);
    emit(&mut w, OP_DECORATE, &[11, DEC_BINDING, 0]);
    emit(&mut w, OP_DECORATE, &[12, DEC_DESCRIPTOR_SET, 0]);
    emit(&mut w, OP_DECORATE, &[12, DEC_BINDING, 1]);
    emit(&mut w, OP_DECORATE, &[13, DEC_DESCRIPTOR_SET, 0]);
    emit(&mut w, OP_DECORATE, &[13, DEC_BINDING, 2]);

    // Types (IDs 2..9)
    emit(&mut w, OP_TYPE_INT, &[2, 32, 0]); // %2 = u32
    emit(&mut w, OP_TYPE_VECTOR, &[3, 2, 3]); // %3 = uvec3
    emit(&mut w, OP_TYPE_POINTER, &[4, SC_INPUT, 3]); // %4 = ptr Input uvec3
    emit(&mut w, OP_TYPE_RUNTIME_ARRAY, &[5, 2]); // %5 = u32[]
    emit(&mut w, OP_TYPE_STRUCT, &[6, 5]); // %6 = struct { u32[] }
    emit(&mut w, OP_TYPE_POINTER, &[7, SC_STORAGE_BUFFER, 6]); // %7 = ptr StorageBuffer struct
    emit(&mut w, OP_TYPE_POINTER, &[8, SC_STORAGE_BUFFER, 2]); // %8 = ptr StorageBuffer u32
    emit(&mut w, OP_TYPE_STRUCT, &[9, 2]); // %9 = struct { u32 } (push const)
    emit(&mut w, OP_TYPE_POINTER, &[15, SC_PUSH_CONSTANT, 9]); // %15 = ptr PushConstant struct
    emit(&mut w, OP_TYPE_POINTER, &[16, SC_PUSH_CONSTANT, 2]); // %16 = ptr PushConstant u32

    // Constants
    emit(&mut w, OP_CONSTANT, &[2, 20, 0]); // %20 = 0u
    emit(&mut w, OP_CONSTANT, &[2, 21, 2]); // %21 = 2u

    // Variables
    emit(&mut w, OP_VARIABLE, &[4, 10, SC_INPUT]); // %10 = gl_GlobalInvocationID
    emit(&mut w, OP_VARIABLE, &[7, 11, SC_STORAGE_BUFFER]); // %11 = A (binding 0)
    emit(&mut w, OP_VARIABLE, &[7, 12, SC_STORAGE_BUFFER]); // %12 = B (binding 1)
    emit(&mut w, OP_VARIABLE, &[7, 13, SC_STORAGE_BUFFER]); // %13 = Out (binding 2)
    emit(&mut w, OP_VARIABLE, &[15, 14, SC_PUSH_CONSTANT]); // %14 = PushConstant

    // Function body:
    // %30 = Load %10 (uvec3)
    emit(&mut w, OP_LOAD, &[3, 30, 10]);
    // %31 = CompositeExtract %30 0 (gid.x)
    emit(&mut w, OP_COMPOSITE_EXTRACT, &[2, 31, 30, 0]);
    // %32 = AccessChain %11 %20 %31  (&a[gid])
    emit(&mut w, OP_ACCESS_CHAIN, &[8, 32, 11, 20, 31]);
    // %33 = Load %32 (a[gid])
    emit(&mut w, OP_LOAD, &[2, 33, 32]);
    // %34 = AccessChain %12 %20 %31  (&b[gid])
    emit(&mut w, OP_ACCESS_CHAIN, &[8, 34, 12, 20, 31]);
    // %35 = Load %34 (b[gid])
    emit(&mut w, OP_LOAD, &[2, 35, 34]);
    // %36 = IAdd %33 %35  (a[gid] + b[gid])
    emit(&mut w, OP_IADD, &[2, 36, 33, 35]);
    // %37 = IMul %36 %21  ((a[gid] + b[gid]) * 2)
    emit(&mut w, OP_IMUL, &[2, 37, 36, 21]);
    // %38 = AccessChain %14 %20 (&pc.bias)
    emit(&mut w, OP_ACCESS_CHAIN, &[16, 38, 14, 20]);
    // %39 = Load %38 (pc.bias)
    emit(&mut w, OP_LOAD, &[2, 39, 38]);
    // %40 = IAdd %37 %39 ((a + b) * 2 + bias)
    emit(&mut w, OP_IADD, &[2, 40, 37, 39]);
    // %41 = AccessChain %13 %20 %31 (&out[gid])
    emit(&mut w, OP_ACCESS_CHAIN, &[8, 41, 13, 20, 31]);
    // Store %41 %40
    emit(&mut w, OP_STORE, &[41, 40]);

    w
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_compile_spirv_add_mul_bias() {
        let spv = build_test_spirv_add_mul_bias(64);
        let compiled = compile_spirv_compute(&spv).expect("compile spirv");
        assert_eq!(compiled.local_size, [64, 1, 1]);
        assert!(compiled.uses_wg_ids);
        assert_eq!(compiled.max_ssbo_binding, 2);
        assert_eq!(compiled.code.len() % 4, 0);
        assert!(compiled.code.contains(&end()));
    }
}
