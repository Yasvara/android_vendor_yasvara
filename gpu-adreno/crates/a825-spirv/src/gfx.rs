//! Zero-dependency SPIR-V 1.0 Vertex & Fragment shader compiler for Adreno Gen8 (`ir3`).
//!
//! Compiles genuine SPIR-V VS and FS binaries into Adreno Gen8 `ir3` machine code:
//! - Vertex Shader (`ExecutionModel::Vertex = 0`):
//!   - `gl_VertexIndex` (`BuiltIn::VertexIndex = 42`) hardware-loaded into `r0.x` (`regid(0, 0)`).
//!   - `gl_Position` (`BuiltIn::Position = 0`) output in `r1.xyzw` (`regid(1, 0)`).
//!   - `Location 0` `vec4` varying output in `r2.xyzw` (`regid(2, 0)`).
//!   - Supports `OpTypeFloat`, `OpTypeInt`, `OpTypeBool`, `OpTypeVector`, `OpConstant`,
//!     `OpConstantComposite`, `OpVariable`, `OpLoad`, `OpStore`, `OpIEqual`, `OpSelect`,
//!     `OpFAdd`, `OpFMul`, `OpCompositeConstruct`, `OpCompositeExtract`.
//! - Fragment Shader (`ExecutionModel::Fragment = 4`):
//!   - `ij_persp_pixel` hardware-loaded into `r0.xy` (`regid(0, 0)`).
//!   - `Location 0` `vec4` varying interpolated via `bary.f (ei)` into `r1.xyzw` (`regid(1, 0)`).
//!   - `Location 0` `vec4` `fragColor` output in `r1.xyzw` (`regid(1, 0)`) or computed regs.

use a825_hw::regid;
use a825_ir3::{
    bary_f, cat2, cmps_u, end, mov_f32_gpr, mov_f32_imm, mov_u32_imm, nop, sel_b32, Cat2Op,
    Cat3Src, CmpCond, MultiSrc,
};
use std::collections::HashMap;

use crate::SPIRV_MAGIC;

// SPIR-V opcodes for graphics shaders
const OP_CAPABILITY: u16 = 17;
const OP_MEMORY_MODEL: u16 = 14;
const OP_ENTRY_POINT: u16 = 15;
const OP_EXECUTION_MODE: u16 = 16;
const OP_TYPE_VOID: u16 = 19;
const OP_TYPE_BOOL: u16 = 20;
const OP_TYPE_INT: u16 = 21;
const OP_TYPE_FLOAT: u16 = 22;
const OP_TYPE_VECTOR: u16 = 23;
const OP_TYPE_POINTER: u16 = 32;
const OP_TYPE_FUNCTION: u16 = 33;
const OP_CONSTANT: u16 = 43;
const OP_CONSTANT_COMPOSITE: u16 = 44;
const OP_FUNCTION: u16 = 54;
const OP_FUNCTION_END: u16 = 56;
const OP_VARIABLE: u16 = 59;
const OP_LOAD: u16 = 61;
const OP_STORE: u16 = 62;
const OP_DECORATE: u16 = 71;
const OP_COMPOSITE_CONSTRUCT: u16 = 80;
const OP_COMPOSITE_EXTRACT: u16 = 81;
const OP_FADD: u16 = 129;
const OP_FMUL: u16 = 133;
const OP_SELECT: u16 = 169;
const OP_IEQUAL: u16 = 170;
const OP_LABEL: u16 = 248;
const OP_RETURN: u16 = 253;

// Execution models
const EXEC_MODEL_VERTEX: u32 = 0;
const EXEC_MODEL_FRAGMENT: u32 = 4;
const EXEC_MODE_ORIGIN_UPPER_LEFT: u32 = 7;

// Storage classes
const SC_INPUT: u32 = 1;
const SC_OUTPUT: u32 = 3;

// Decorations
const DEC_BUILTIN: u32 = 11;
const DEC_LOCATION: u32 = 30;

// BuiltIns
const BUILTIN_POSITION: u32 = 0;
const BUILTIN_VERTEX_INDEX: u32 = 42;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GraphicsStage {
    Vertex,
    Fragment,
}

#[derive(Debug, Clone)]
pub struct CompiledGraphicsShader {
    pub stage: GraphicsStage,
    pub code: Vec<u64>,
    pub full_regs: u32,
    pub half_regs: u32,
    pub constlen_vec4: u32,
    /// VS: `gl_VertexIndex` hardware input regid (`r0.x = 0`).
    pub vertex_id_regid: u32,
    /// VS: `gl_Position` output base regid (`r1.x = 4`).
    pub pos_regid: u32,
    /// VS: `Location 0` vec4 color output base regid (`r2.x = 8`).
    pub out_color_regid: u32,
    /// FS: `ij_persp_pixel` hardware input regid (`r0.x = 0`).
    pub ij_persp_regid: u32,
    /// FS: `gl_FragCoord` (`BuiltIn::FragCoord = 15`) base regid (`XY=base, ZW=base+2`), or `REGID_UNUSED`.
    pub frag_coord_regid: u32,
    /// FS: `gl_FrontFacing` (`BuiltIn::FrontFacing = 17`) regid, or `REGID_UNUSED`.
    pub face_regid: u32,
    /// FS: `Location 0` MRT0 color output base regid (`r1.x = 4`).
    pub fs_out_color_regid: u32,
    /// Number of scalar non-position varyings (`4` for 1 `vec4` color).
    pub num_varyings_scalar: u32,
    /// Bitmask of FS scalar varyings (`0..31`) decorated `Flat` (`INTERP_FLAT = 1`).
    pub flat_interp_mask: u32,
    /// FS: whether the fragment shader writes at least one color `Location` output.
    pub fs_has_color_out: bool,
    /// FS: `gl_FragDepth` (`BuiltIn::FragDepth = 22`) output regid, or `REGID_UNUSED`.
    pub fs_frag_depth_regid: u32,
    /// VFD vertex input attributes (`Location N` -> assigned GPR base).
    pub vfd_inputs: Vec<crate::gfx_io::VsInputAttr>,
}

#[derive(Debug, Clone, Copy)]
enum Val {
    Scalar(u8),
    Vec4([u8; 4]),
}

#[derive(Debug, Clone, Copy)]
enum GfxVar {
    InVertexIndex,
    InLocation(u32),
    OutPosition,
    OutLocation(u32),
}

fn emit_raw_nops(code: &mut Vec<u64>) {
    // Gen8 alu->alu latency is 3 cycles
    code.push(nop());
    code.push(nop());
    code.push(nop());
}

/// Compile a Vulkan SPIR-V Vertex or Fragment shader (`&[u32]`) to Adreno Gen8 `ir3`.
pub fn compile_spirv_graphics(words: &[u32]) -> Result<CompiledGraphicsShader, String> {
    crate::compiler::compile_graphics(words)
}

#[allow(dead_code)]
fn _legacy_compile_spirv_graphics(words: &[u32]) -> Result<CompiledGraphicsShader, String> {
    if words.len() < 5 || words[0] != SPIRV_MAGIC {
        return Err("invalid SPIR-V header/magic".into());
    }

    let mut stage: Option<GraphicsStage> = None;
    let mut dec_builtin: HashMap<u32, u32> = HashMap::new();
    let mut dec_location: HashMap<u32, u32> = HashMap::new();
    let mut const_scalar: HashMap<u32, u32> = HashMap::new();
    let mut const_vec4: HashMap<u32, [u32; 4]> = HashMap::new();
    let mut vars: HashMap<u32, GfxVar> = HashMap::new();

    // Pass 1: metadata, decorations, constants, interface variables
    let mut idx = 5usize;
    while idx < words.len() {
        let hdr = words[idx];
        let wc = (hdr >> 16) as usize;
        let op = (hdr & 0xffff) as u16;
        if wc == 0 || idx + wc > words.len() {
            return Err(format!("truncated SPIR-V instruction at word {idx}"));
        }
        let ops = &words[idx + 1..idx + wc];
        match op {
            OP_ENTRY_POINT if !ops.is_empty() => match ops[0] {
                EXEC_MODEL_VERTEX => stage = Some(GraphicsStage::Vertex),
                EXEC_MODEL_FRAGMENT => stage = Some(GraphicsStage::Fragment),
                _ => {}
            },
            OP_DECORATE if ops.len() >= 3 => match ops[1] {
                DEC_BUILTIN => {
                    dec_builtin.insert(ops[0], ops[2]);
                }
                DEC_LOCATION => {
                    dec_location.insert(ops[0], ops[2]);
                }
                _ => {}
            },
            OP_CONSTANT if ops.len() >= 3 => {
                const_scalar.insert(ops[1], ops[2]);
            }
            OP_CONSTANT_COMPOSITE if ops.len() >= 6 => {
                let c0 = *const_scalar.get(&ops[2]).unwrap_or(&0);
                let c1 = *const_scalar.get(&ops[3]).unwrap_or(&0);
                let c2 = *const_scalar.get(&ops[4]).unwrap_or(&0);
                let c3 = *const_scalar.get(&ops[5]).unwrap_or(&0);
                const_vec4.insert(ops[1], [c0, c1, c2, c3]);
            }
            OP_VARIABLE if ops.len() >= 3 => {
                let id = ops[1];
                let sc = ops[2];
                match sc {
                    SC_INPUT => {
                        if dec_builtin.get(&id) == Some(&BUILTIN_VERTEX_INDEX) {
                            vars.insert(id, GfxVar::InVertexIndex);
                        } else if let Some(&loc) = dec_location.get(&id) {
                            vars.insert(id, GfxVar::InLocation(loc));
                        }
                    }
                    SC_OUTPUT => {
                        if dec_builtin.get(&id) == Some(&BUILTIN_POSITION) {
                            vars.insert(id, GfxVar::OutPosition);
                        } else if let Some(&loc) = dec_location.get(&id) {
                            vars.insert(id, GfxVar::OutLocation(loc));
                        }
                    }
                    _ => {}
                }
            }
            _ => {}
        }
        idx += wc;
    }

    let stage = stage.ok_or_else(|| "SPIR-V module has no Vertex or Fragment OpEntryPoint".to_string())?;

    // Pass 2: emit Gen8 ir3 instructions
    let mut code: Vec<u64> = Vec::with_capacity(64);
    let mut vals: HashMap<u32, Val> = HashMap::new();
    // Fixed ABI registers:
    // VS: r0.x = gl_VertexIndex (0), r1.xyzw = gl_Position (4..7), r2.xyzw = out_color (8..11), scratch starts at r3.x (12)
    // FS: r0.xy = ij_persp_pixel (0..1), r1.xyzw = fragColor (4..7), scratch starts at r2.x (8)
    let mut next_reg: u8 = match stage {
        GraphicsStage::Vertex => 12,
        GraphicsStage::Fragment => 8,
    };
    let mut emitted_bary_ei = false;
    let mut num_varyings_scalar = 0u32;

    let alloc_reg = |nr: &mut u8| -> Result<u8, String> {
        if *nr >= 188 {
            return Err("exceeded ir3 register file".into());
        }
        let r = *nr;
        *nr += 1;
        Ok(r)
    };

    let alloc_vec4 = |nr: &mut u8| -> Result<[u8; 4], String> {
        // Align to 4-component boundary for clean vec4 register allocation
        if (*nr & 3) != 0 {
            *nr = (*nr + 3) & !3;
        }
        let b = *nr;
        if b + 4 >= 188 {
            return Err("exceeded ir3 register file".into());
        }
        *nr += 4;
        Ok([b, b + 1, b + 2, b + 3])
    };

    let materialize_val = |id: u32,
                           vals: &mut HashMap<u32, Val>,
                           const_scalar: &HashMap<u32, u32>,
                           const_vec4: &HashMap<u32, [u32; 4]>,
                           next_reg: &mut u8,
                           code: &mut Vec<u64>|
     -> Result<Val, String> {
        if let Some(&v) = vals.get(&id) {
            return Ok(v);
        }
        if let Some(&c) = const_scalar.get(&id) {
            let r = alloc_reg(next_reg)?;
            code.push(mov_u32_imm(r, c));
            emit_raw_nops(code);
            let v = Val::Scalar(r);
            vals.insert(id, v);
            return Ok(v);
        }
        if let Some(&cv) = const_vec4.get(&id) {
            let regs = alloc_vec4(next_reg)?;
            for i in 0..4 {
                code.push(mov_f32_imm(regs[i], f32::from_bits(cv[i])));
            }
            emit_raw_nops(code);
            let v = Val::Vec4(regs);
            vals.insert(id, v);
            return Ok(v);
        }
        Err(format!("unresolved SPIR-V graphics SSA id %{id}"))
    };

    idx = 5;
    while idx < words.len() {
        let hdr = words[idx];
        let wc = (hdr >> 16) as usize;
        let op = (hdr & 0xffff) as u16;
        let ops = &words[idx + 1..idx + wc];

        match op {
            OP_LOAD if ops.len() >= 3 => {
                let res_id = ops[1];
                let ptr_id = ops[2];
                if let Some(&gv) = vars.get(&ptr_id) {
                    match gv {
                        GfxVar::InVertexIndex => {
                            // Hardware pre-loads gl_VertexIndex into r0.x (regid 0)
                            vals.insert(res_id, Val::Scalar(0));
                        }
                        GfxVar::InLocation(loc) => {
                            // Fragment varying interpolation via 4 scalar bary.f instructions
                            // with (ei) on the final component (loc*4 + 3)
                            let dst = alloc_vec4(&mut next_reg)?;
                            let base_loc = (loc * 4) as u16;
                            for c in 0..4u16 {
                                let is_last = c == 3;
                                code.push(bary_f(dst[c as usize], base_loc + c, 0, 0, is_last, false));
                            }
                            emit_raw_nops(&mut code);
                            emitted_bary_ei = true;
                            num_varyings_scalar = num_varyings_scalar.max((loc + 1) * 4);
                            vals.insert(res_id, Val::Vec4(dst));
                        }
                        _ => {}
                    }
                }
            }
            OP_IEQUAL if ops.len() >= 4 => {
                let res_id = ops[1];
                let lhs = match materialize_val(
                    ops[2],
                    &mut vals,
                    &const_scalar,
                    &const_vec4,
                    &mut next_reg,
                    &mut code,
                )? {
                    Val::Scalar(r) => r,
                    Val::Vec4(v) => v[0],
                };
                let dst = alloc_reg(&mut next_reg)?;
                if let Some(&imm) = const_scalar.get(&ops[3]) {
                    if imm <= 1023 {
                        code.push(cmps_u(
                            CmpCond::Eq,
                            dst,
                            MultiSrc::Gpr(lhs),
                            MultiSrc::Imm11(imm as i16),
                        ));
                    } else {
                        let rhs = match materialize_val(
                            ops[3],
                            &mut vals,
                            &const_scalar,
                            &const_vec4,
                            &mut next_reg,
                            &mut code,
                        )? {
                            Val::Scalar(r) => r,
                            Val::Vec4(v) => v[0],
                        };
                        code.push(cmps_u(CmpCond::Eq, dst, MultiSrc::Gpr(lhs), MultiSrc::Gpr(rhs)));
                    }
                } else {
                    let rhs = match materialize_val(
                        ops[3],
                        &mut vals,
                        &const_scalar,
                        &const_vec4,
                        &mut next_reg,
                        &mut code,
                    )? {
                        Val::Scalar(r) => r,
                        Val::Vec4(v) => v[0],
                    };
                    code.push(cmps_u(CmpCond::Eq, dst, MultiSrc::Gpr(lhs), MultiSrc::Gpr(rhs)));
                }
                emit_raw_nops(&mut code);
                vals.insert(res_id, Val::Scalar(dst));
            }
            OP_SELECT if ops.len() >= 5 => {
                let res_id = ops[1];
                let cond_r = match materialize_val(
                    ops[2],
                    &mut vals,
                    &const_scalar,
                    &const_vec4,
                    &mut next_reg,
                    &mut code,
                )? {
                    Val::Scalar(r) => r,
                    Val::Vec4(v) => v[0],
                };
                let t_val = materialize_val(
                    ops[3],
                    &mut vals,
                    &const_scalar,
                    &const_vec4,
                    &mut next_reg,
                    &mut code,
                )?;
                let f_val = materialize_val(
                    ops[4],
                    &mut vals,
                    &const_scalar,
                    &const_vec4,
                    &mut next_reg,
                    &mut code,
                )?;
                match (t_val, f_val) {
                    (Val::Vec4(tv), Val::Vec4(fv)) => {
                        let dst = alloc_vec4(&mut next_reg)?;
                        for c in 0..4 {
                            code.push(sel_b32(
                                dst[c],
                                Cat3Src::Gpr(tv[c]),
                                cond_r,
                                Cat3Src::Gpr(fv[c]),
                            ));
                        }
                        emit_raw_nops(&mut code);
                        vals.insert(res_id, Val::Vec4(dst));
                    }
                    (Val::Scalar(tr), Val::Scalar(fr)) => {
                        let dst = alloc_reg(&mut next_reg)?;
                        code.push(sel_b32(dst, Cat3Src::Gpr(tr), cond_r, Cat3Src::Gpr(fr)));
                        emit_raw_nops(&mut code);
                        vals.insert(res_id, Val::Scalar(dst));
                    }
                    _ => return Err("mismatched OpSelect operand shapes".into()),
                }
            }
            OP_FADD | OP_FMUL if ops.len() >= 4 => {
                let res_id = ops[1];
                let a = materialize_val(
                    ops[2],
                    &mut vals,
                    &const_scalar,
                    &const_vec4,
                    &mut next_reg,
                    &mut code,
                )?;
                let b = materialize_val(
                    ops[3],
                    &mut vals,
                    &const_scalar,
                    &const_vec4,
                    &mut next_reg,
                    &mut code,
                )?;
                let c2op = if op == OP_FADD { Cat2Op::AddF } else { Cat2Op::MulF };
                match (a, b) {
                    (Val::Vec4(av), Val::Vec4(bv)) => {
                        let dst = alloc_vec4(&mut next_reg)?;
                        for c in 0..4 {
                            code.push(cat2(c2op, dst[c], MultiSrc::Gpr(av[c]), MultiSrc::Gpr(bv[c])));
                        }
                        emit_raw_nops(&mut code);
                        vals.insert(res_id, Val::Vec4(dst));
                    }
                    (Val::Scalar(ar), Val::Scalar(br)) => {
                        let dst = alloc_reg(&mut next_reg)?;
                        code.push(cat2(c2op, dst, MultiSrc::Gpr(ar), MultiSrc::Gpr(br)));
                        emit_raw_nops(&mut code);
                        vals.insert(res_id, Val::Scalar(dst));
                    }
                    _ => return Err("mismatched float binary op shapes".into()),
                }
            }
            OP_COMPOSITE_CONSTRUCT if ops.len() >= 6 => {
                let res_id = ops[1];
                let dst = alloc_vec4(&mut next_reg)?;
                for c in 0..4 {
                    let v = materialize_val(
                        ops[2 + c],
                        &mut vals,
                        &const_scalar,
                        &const_vec4,
                        &mut next_reg,
                        &mut code,
                    )?;
                    let sr = match v {
                        Val::Scalar(r) => r,
                        Val::Vec4(vv) => vv[0],
                    };
                    code.push(mov_f32_gpr(dst[c], sr));
                }
                emit_raw_nops(&mut code);
                vals.insert(res_id, Val::Vec4(dst));
            }
            OP_COMPOSITE_EXTRACT if ops.len() >= 4 => {
                let res_id = ops[1];
                let comp = ops[3] as usize;
                let v = materialize_val(
                    ops[2],
                    &mut vals,
                    &const_scalar,
                    &const_vec4,
                    &mut next_reg,
                    &mut code,
                )?;
                match v {
                    Val::Vec4(vv) if comp < 4 => {
                        vals.insert(res_id, Val::Scalar(vv[comp]));
                    }
                    Val::Scalar(r) => {
                        vals.insert(res_id, Val::Scalar(r));
                    }
                    _ => return Err("invalid OpCompositeExtract index".into()),
                }
            }
            OP_STORE if ops.len() >= 2 => {
                let ptr_id = ops[0];
                let obj_id = ops[1];
                if let Some(&gv) = vars.get(&ptr_id) {
                    let v = materialize_val(
                        obj_id,
                        &mut vals,
                        &const_scalar,
                        &const_vec4,
                        &mut next_reg,
                        &mut code,
                    )?;
                    let src_vec = match v {
                        Val::Vec4(vv) => vv,
                        Val::Scalar(r) => [r, r, r, r],
                    };
                    let target_base: u8 = match (stage, gv) {
                        (GraphicsStage::Vertex, GfxVar::OutPosition) => 4,  // r1.xyzw
                        (GraphicsStage::Vertex, GfxVar::OutLocation(0)) => {
                            num_varyings_scalar = num_varyings_scalar.max(4);
                            8 // r2.xyzw
                        }
                        (GraphicsStage::Fragment, GfxVar::OutLocation(0)) => 4, // r1.xyzw
                        _ => continue,
                    };
                    for c in 0..4u8 {
                        if src_vec[c as usize] != target_base + c {
                            code.push(mov_f32_gpr(target_base + c, src_vec[c as usize]));
                        }
                    }
                }
            }
            _ => {}
        }
        idx += wc;
    }

    // Critical A8XX FS rule: if FS had no inputs, emit dummy `(ei)` bary.f to release LM
    if stage == GraphicsStage::Fragment && !emitted_bary_ei {
        code.push(bary_f(regid(63, 0) as u8, 0, 0, 0, true, false));
    }

    // Drain pipeline before end
    emit_raw_nops(&mut code);
    code.push(end());
    // Pad to 128-byte (16-instruction) alignment for SP_VS/PS_INSTR_SIZE (128B units!)
    while code.len() % 16 != 0 {
        code.push(nop());
    }

    let full_regs = (((next_reg as u32) + 3) / 4).max(3);

    Ok(CompiledGraphicsShader {
        stage,
        code,
        full_regs,
        half_regs: 0,
        constlen_vec4: 4,
        vertex_id_regid: regid(0, 0),
        pos_regid: regid(1, 0),
        out_color_regid: regid(2, 0),
        ij_persp_regid: regid(0, 0),
        frag_coord_regid: a825_hw::REGID_UNUSED,
        face_regid: a825_hw::REGID_UNUSED,
        fs_out_color_regid: regid(1, 0),
        num_varyings_scalar,
        flat_interp_mask: 0,
        fs_has_color_out: true,
        fs_frag_depth_regid: a825_hw::REGID_UNUSED,
        vfd_inputs: Vec::new(),
    })
}

fn emit_spv(out: &mut Vec<u32>, op: u16, operands: &[u32]) {
    let wc = (operands.len() + 1) as u32;
    out.push((wc << 16) | (op as u32));
    out.extend_from_slice(operands);
}

fn push_spv_str(args: &mut Vec<u32>, s: &str) {
    let mut bytes = s.as_bytes().to_vec();
    bytes.push(0);
    while bytes.len() % 4 != 0 {
        bytes.push(0);
    }
    for chunk in bytes.chunks_exact(4) {
        args.push(u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]));
    }
}

/// Build a valid SPIR-V 1.0 Vertex Shader for the first RGB gradient triangle:
/// - `v0 (VertexIndex == 0)`: pos `(-0.75, -0.75, 0.0, 1.0)`, color `(1, 0, 0, 1)` (Red)
/// - `v1 (VertexIndex == 1)`: pos `( 0.75, -0.75, 0.0, 1.0)`, color `(0, 1, 0, 1)` (Green)
/// - `v2 (VertexIndex == 2)`: pos `( 0.00,  0.75, 0.0, 1.0)`, color `(0, 0, 1, 1)` (Blue)
pub fn build_test_spirv_triangle_vs() -> Vec<u32> {
    let mut spv = vec![SPIRV_MAGIC, 0x0001_0000, 0, 64, 0];
    emit_spv(&mut spv, OP_CAPABILITY, &[1]); // Shader
    emit_spv(&mut spv, OP_MEMORY_MODEL, &[0, 1]); // Logical, GLSL450

    let mut ep = vec![EXEC_MODEL_VERTEX, 4]; // main = %4
    push_spv_str(&mut ep, "main");
    ep.extend_from_slice(&[10, 11, 12]); // in_vid, out_pos, out_col
    emit_spv(&mut spv, OP_ENTRY_POINT, &ep);

    // Decorations
    emit_spv(&mut spv, OP_DECORATE, &[10, DEC_BUILTIN, BUILTIN_VERTEX_INDEX]);
    emit_spv(&mut spv, OP_DECORATE, &[11, DEC_BUILTIN, BUILTIN_POSITION]);
    emit_spv(&mut spv, OP_DECORATE, &[12, DEC_LOCATION, 0]);

    // Types
    emit_spv(&mut spv, OP_TYPE_VOID, &[1]);
    emit_spv(&mut spv, OP_TYPE_FUNCTION, &[2, 1]);
    emit_spv(&mut spv, OP_TYPE_BOOL, &[3]);
    emit_spv(&mut spv, OP_TYPE_INT, &[5, 32, 0]); // u32
    emit_spv(&mut spv, OP_TYPE_FLOAT, &[6, 32]); // f32
    emit_spv(&mut spv, OP_TYPE_VECTOR, &[7, 6, 4]); // vec4
    emit_spv(&mut spv, OP_TYPE_POINTER, &[8, SC_INPUT, 5]);
    emit_spv(&mut spv, OP_TYPE_POINTER, &[9, SC_OUTPUT, 7]);

    // Variables
    emit_spv(&mut spv, OP_VARIABLE, &[8, 10, SC_INPUT]); // %10 = gl_VertexIndex
    emit_spv(&mut spv, OP_VARIABLE, &[9, 11, SC_OUTPUT]); // %11 = gl_Position
    emit_spv(&mut spv, OP_VARIABLE, &[9, 12, SC_OUTPUT]); // %12 = outColor (loc 0)

    // Scalar constants
    emit_spv(&mut spv, OP_CONSTANT, &[5, 20, 0]); // %20 = 0u
    emit_spv(&mut spv, OP_CONSTANT, &[5, 21, 1]); // %21 = 1u
    emit_spv(&mut spv, OP_CONSTANT, &[6, 22, (0.0f32).to_bits()]);
    emit_spv(&mut spv, OP_CONSTANT, &[6, 23, (1.0f32).to_bits()]);
    emit_spv(&mut spv, OP_CONSTANT, &[6, 24, (0.75f32).to_bits()]);
    emit_spv(&mut spv, OP_CONSTANT, &[6, 25, (-0.75f32).to_bits()]);

    // Composite vec4 constants
    emit_spv(&mut spv, OP_CONSTANT_COMPOSITE, &[7, 30, 25, 25, 22, 23]); // pos0 = (-0.75, -0.75, 0, 1)
    emit_spv(&mut spv, OP_CONSTANT_COMPOSITE, &[7, 31, 24, 25, 22, 23]); // pos1 = ( 0.75, -0.75, 0, 1)
    emit_spv(&mut spv, OP_CONSTANT_COMPOSITE, &[7, 32, 22, 24, 22, 23]); // pos2 = ( 0.00,  0.75, 0, 1)
    emit_spv(&mut spv, OP_CONSTANT_COMPOSITE, &[7, 33, 23, 22, 22, 23]); // col0 = Red
    emit_spv(&mut spv, OP_CONSTANT_COMPOSITE, &[7, 34, 22, 23, 22, 23]); // col1 = Green
    emit_spv(&mut spv, OP_CONSTANT_COMPOSITE, &[7, 35, 22, 22, 23, 23]); // col2 = Blue

    // Function body
    emit_spv(&mut spv, OP_FUNCTION, &[1, 4, 0, 2]);
    emit_spv(&mut spv, OP_LABEL, &[40]);
    emit_spv(&mut spv, OP_LOAD, &[5, 41, 10]); // %41 = gl_VertexIndex
    emit_spv(&mut spv, OP_IEQUAL, &[3, 42, 41, 20]); // %42 = (vid == 0)
    emit_spv(&mut spv, OP_IEQUAL, &[3, 43, 41, 21]); // %43 = (vid == 1)
    emit_spv(&mut spv, OP_SELECT, &[7, 44, 43, 31, 32]); // %44 = (vid==1) ? pos1 : pos2
    emit_spv(&mut spv, OP_SELECT, &[7, 45, 42, 30, 44]); // %45 = (vid==0) ? pos0 : %44
    emit_spv(&mut spv, OP_SELECT, &[7, 46, 43, 34, 35]); // %46 = (vid==1) ? col1 : col2
    emit_spv(&mut spv, OP_SELECT, &[7, 47, 42, 33, 46]); // %47 = (vid==0) ? col0 : %46
    emit_spv(&mut spv, OP_STORE, &[11, 45]); // gl_Position = %45
    emit_spv(&mut spv, OP_STORE, &[12, 47]); // outColor = %47
    emit_spv(&mut spv, OP_RETURN, &[]);
    emit_spv(&mut spv, OP_FUNCTION_END, &[]);
    spv
}

/// Build a valid SPIR-V 1.0 Fragment Shader that interpolates `Location 0` `vec4` color
/// and writes it to `Location 0` `fragColor`.
pub fn build_test_spirv_triangle_fs() -> Vec<u32> {
    let mut spv = vec![SPIRV_MAGIC, 0x0001_0000, 0, 32, 0];
    emit_spv(&mut spv, OP_CAPABILITY, &[1]); // Shader
    emit_spv(&mut spv, OP_MEMORY_MODEL, &[0, 1]); // Logical, GLSL450

    let mut ep = vec![EXEC_MODEL_FRAGMENT, 4]; // main = %4
    push_spv_str(&mut ep, "main");
    ep.extend_from_slice(&[10, 11]); // in_col, out_col
    emit_spv(&mut spv, OP_ENTRY_POINT, &ep);
    emit_spv(&mut spv, OP_EXECUTION_MODE, &[4, EXEC_MODE_ORIGIN_UPPER_LEFT]);

    emit_spv(&mut spv, OP_DECORATE, &[10, DEC_LOCATION, 0]);
    emit_spv(&mut spv, OP_DECORATE, &[11, DEC_LOCATION, 0]);

    emit_spv(&mut spv, OP_TYPE_VOID, &[1]);
    emit_spv(&mut spv, OP_TYPE_FUNCTION, &[2, 1]);
    emit_spv(&mut spv, OP_TYPE_FLOAT, &[6, 32]);
    emit_spv(&mut spv, OP_TYPE_VECTOR, &[7, 6, 4]);
    emit_spv(&mut spv, OP_TYPE_POINTER, &[8, SC_INPUT, 7]);
    emit_spv(&mut spv, OP_TYPE_POINTER, &[9, SC_OUTPUT, 7]);

    emit_spv(&mut spv, OP_VARIABLE, &[8, 10, SC_INPUT]); // %10 = inColor (loc 0)
    emit_spv(&mut spv, OP_VARIABLE, &[9, 11, SC_OUTPUT]); // %11 = fragColor (loc 0)

    emit_spv(&mut spv, OP_FUNCTION, &[1, 4, 0, 2]);
    emit_spv(&mut spv, OP_LABEL, &[20]);
    emit_spv(&mut spv, OP_LOAD, &[7, 21, 10]); // %21 = inColor
    emit_spv(&mut spv, OP_STORE, &[11, 21]); // fragColor = %21
    emit_spv(&mut spv, OP_RETURN, &[]);
    emit_spv(&mut spv, OP_FUNCTION_END, &[]);
    spv
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_compile_triangle_vs_and_fs() {
        let vs_spv = build_test_spirv_triangle_vs();
        let vs = compile_spirv_graphics(&vs_spv).expect("VS compile");
        assert_eq!(vs.stage, GraphicsStage::Vertex);
        assert_eq!(vs.num_varyings_scalar, 4);
        assert_eq!(vs.code.len() % 16, 0);
        assert!(vs.code.contains(&end()));

        let fs_spv = build_test_spirv_triangle_fs();
        let fs = compile_spirv_graphics(&fs_spv).expect("FS compile");
        assert_eq!(fs.stage, GraphicsStage::Fragment);
        assert_eq!(fs.num_varyings_scalar, 4);
        assert_eq!(fs.code.len() % 16, 0);
        // Must contain bary.f with EI bit (bit 47) set
        assert!(fs.code.iter().any(|&ins| (ins >> 61) == 2 && ((ins >> 53) & 0x3f) == 0b111001 && ((ins >> 47) & 1) == 1));
    }
}
