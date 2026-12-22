//! Zero-dependency SPIR-V 1.0–1.6 binary decoder and shader reflection module.

#![allow(dead_code)]

use crate::SPIRV_MAGIC;
use std::collections::HashMap;

const OP_UNDEF: u16 = 1;
const OP_EXT_INST_IMPORT: u16 = 11;
const OP_ENTRY_POINT: u16 = 15;
const OP_EXECUTION_MODE: u16 = 16;
const OP_TYPE_VOID: u16 = 19;
const OP_TYPE_BOOL: u16 = 20;
const OP_TYPE_INT: u16 = 21;
const OP_TYPE_FLOAT: u16 = 22;
const OP_TYPE_VECTOR: u16 = 23;
const OP_TYPE_MATRIX: u16 = 24;
const OP_TYPE_IMAGE: u16 = 25;
const OP_TYPE_SAMPLER: u16 = 26;
const OP_TYPE_SAMPLED_IMAGE: u16 = 27;
const OP_TYPE_ARRAY: u16 = 28;
const OP_TYPE_RUNTIME_ARRAY: u16 = 29;
const OP_TYPE_STRUCT: u16 = 30;
const OP_TYPE_POINTER: u16 = 32;
const OP_TYPE_FUNCTION: u16 = 33;
const OP_CONSTANT_TRUE: u16 = 41;
const OP_CONSTANT_FALSE: u16 = 42;
const OP_CONSTANT: u16 = 43;
const OP_CONSTANT_COMPOSITE: u16 = 44;
const OP_CONSTANT_NULL: u16 = 46;
const OP_SPEC_CONSTANT_TRUE: u16 = 48;
const OP_SPEC_CONSTANT_FALSE: u16 = 49;
const OP_SPEC_CONSTANT: u16 = 50;
const OP_FUNCTION: u16 = 54;
const OP_FUNCTION_PARAMETER: u16 = 55;
const OP_FUNCTION_END: u16 = 56;
const OP_VARIABLE: u16 = 59;
const OP_DECORATE: u16 = 71;
const OP_MEMBER_DECORATE: u16 = 72;
const OP_LABEL: u16 = 248;
const OP_EXECUTION_MODE_ID: u16 = 331;

const EXEC_MODE_ORIGIN_UPPER_LEFT: u32 = 7;
const EXEC_MODE_EARLY_FRAGMENT_TESTS: u32 = 9;
const EXEC_MODE_DEPTH_REPLACING: u32 = 12;
const EXEC_MODE_LOCAL_SIZE: u32 = 17;
const EXEC_MODE_LOCAL_SIZE_ID: u32 = 38;

const DEC_SPEC_ID: u32 = 1;
const DEC_BLOCK: u32 = 2;
const DEC_BUFFER_BLOCK: u32 = 3;
const DEC_ROW_MAJOR: u32 = 4;
const DEC_COL_MAJOR: u32 = 5;
const DEC_ARRAY_STRIDE: u32 = 6;
const DEC_MATRIX_STRIDE: u32 = 7;
const DEC_BUILTIN: u32 = 11;
const DEC_NO_PERSPECTIVE: u32 = 13;
const DEC_FLAT: u32 = 14;
const DEC_COHERENT: u32 = 23;
const DEC_NON_WRITABLE: u32 = 24;
const DEC_NON_READABLE: u32 = 25;
const DEC_LOCATION: u32 = 30;
const DEC_COMPONENT: u32 = 31;
const DEC_BINDING: u32 = 33;
const DEC_DESCRIPTOR_SET: u32 = 34;
const DEC_OFFSET: u32 = 35;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum ExecutionModel {
    Vertex = 0,
    TessCtrl = 1,
    TessEval = 2,
    Geometry = 3,
    Fragment = 4,
    GLCompute = 5,
}

impl ExecutionModel {
    pub fn from_u32(v: u32) -> Option<Self> {
        match v {
            0 => Some(Self::Vertex),
            1 => Some(Self::TessCtrl),
            2 => Some(Self::TessEval),
            3 => Some(Self::Geometry),
            4 => Some(Self::Fragment),
            5 => Some(Self::GLCompute),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryPoint {
    pub model: ExecutionModel,
    pub func_id: u32,
    pub name: String,
    pub interface_vars: Vec<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecutionMode {
    LocalSize { x: u32, y: u32, z: u32 },
    OriginUpperLeft,
    DepthReplacing,
    EarlyFragmentTests,
    LocalSizeId { x_id: u32, y_id: u32, z_id: u32 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtInstSet {
    pub id: u32,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SpirvType {
    Void,
    Bool,
    Int { width: u32, signed: bool },
    Float { width: u32 },
    Vector { elem: u32, count: u32 },
    Matrix { col_type: u32, cols: u32 },
    Image {
        sampled_type: u32,
        dim: u32,
        depth: u32,
        arrayed: u32,
        ms: u32,
        sampled: u32,
        format: u32,
    },
    Sampler,
    SampledImage { image_type: u32 },
    Array { elem: u32, len_id: u32 },
    RuntimeArray { elem: u32 },
    Struct { members: Vec<u32> },
    Pointer { storage_class: u32, pointee: u32 },
    Function { ret: u32, params: Vec<u32> },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SpirvConst {
    Bool(bool),
    Scalar(u64),
    Composite(Vec<u32>),
    Null(u32),
    Undef(u32),
    SpecScalar { spec_id: Option<u32>, default: u64 },
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Decorations {
    pub builtin: Option<u32>,
    pub location: Option<u32>,
    pub component: Option<u32>,
    pub binding: Option<u32>,
    pub descriptor_set: Option<u32>,
    pub offset: Option<u32>,
    pub array_stride: Option<u32>,
    pub matrix_stride: Option<u32>,
    pub row_major: bool,
    pub col_major: bool,
    pub flat: bool,
    pub no_perspective: bool,
    pub block: bool,
    pub buffer_block: bool,
    pub spec_id: Option<u32>,
    pub non_writable: bool,
    pub non_readable: bool,
    pub coherent: bool,
}

pub type MemberDecorations = Decorations;

impl Decorations {
    fn apply(&mut self, decoration: u32, operands: &[u32]) {
        match decoration {
            DEC_SPEC_ID => self.spec_id = operands.first().copied(),
            DEC_BLOCK => self.block = true,
            DEC_BUFFER_BLOCK => self.buffer_block = true,
            DEC_ROW_MAJOR => self.row_major = true,
            DEC_COL_MAJOR => self.col_major = true,
            DEC_ARRAY_STRIDE => self.array_stride = operands.first().copied(),
            DEC_MATRIX_STRIDE => self.matrix_stride = operands.first().copied(),
            DEC_BUILTIN => self.builtin = operands.first().copied(),
            DEC_NO_PERSPECTIVE => self.no_perspective = true,
            DEC_FLAT => self.flat = true,
            DEC_COHERENT => self.coherent = true,
            DEC_NON_WRITABLE => self.non_writable = true,
            DEC_NON_READABLE => self.non_readable = true,
            DEC_LOCATION => self.location = operands.first().copied(),
            DEC_COMPONENT => self.component = operands.first().copied(),
            DEC_BINDING => self.binding = operands.first().copied(),
            DEC_DESCRIPTOR_SET => self.descriptor_set = operands.first().copied(),
            DEC_OFFSET => self.offset = operands.first().copied(),
            _ => {}
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpirvVar {
    pub id: u32,
    pub ptr_type_id: u32,
    pub pointee_type_id: u32,
    pub storage_class: u32,
    pub initializer: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawInst {
    pub opcode: u16,
    pub words: Vec<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpirvBlock {
    pub label_id: u32,
    pub insts: Vec<RawInst>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpirvFunc {
    pub id: u32,
    pub ret_type: u32,
    pub param_ids: Vec<u32>,
    pub blocks: Vec<SpirvBlock>,
}

#[derive(Debug, Clone, Default)]
pub struct SpirvModule {
    pub version: u32,
    pub generator: u32,
    pub bound: u32,
    pub schema: u32,
    pub entry_points: Vec<EntryPoint>,
    pub execution_modes: HashMap<u32, Vec<ExecutionMode>>,
    pub ext_inst_sets: Vec<ExtInstSet>,
    pub glsl_std_450_id: Option<u32>,
    pub types: HashMap<u32, SpirvType>,
    pub consts: HashMap<u32, SpirvConst>,
    pub decorations: HashMap<u32, Decorations>,
    pub member_decorations: HashMap<(u32, u32), MemberDecorations>,
    pub global_vars: Vec<SpirvVar>,
    pub vars: HashMap<u32, SpirvVar>,
    pub functions: HashMap<u32, SpirvFunc>,
}

fn decode_spirv_string(words: &[u32]) -> (String, usize) {
    let mut bytes = Vec::new();
    let mut consumed = 0usize;
    for &w in words {
        consumed += 1;
        let b = w.to_le_bytes();
        let mut found_nul = false;
        for byte in b {
            if byte == 0 {
                found_nul = true;
                break;
            }
            bytes.push(byte);
        }
        if found_nul {
            break;
        }
    }
    (String::from_utf8_lossy(&bytes).into_owned(), consumed)
}

impl SpirvModule {
    /// Parse a SPIR-V 1.0–1.6 binary stream (`&[u32]`) into a structured module.
    pub fn parse(words: &[u32]) -> Result<Self, String> {
        if words.len() < 5 {
            return Err("SPIR-V binary too short for header".into());
        }
        if words[0] != SPIRV_MAGIC {
            return Err(format!("invalid SPIR-V magic: 0x{:08x}", words[0]));
        }

        let version = words[1];
        let major = (version >> 16) & 0xff;
        let minor = (version >> 8) & 0xff;
        if major != 1 || minor > 6 {
            return Err(format!("unsupported SPIR-V version: {}.{}", major, minor));
        }

        let mut module = Self {
            version,
            generator: words[2],
            bound: words[3],
            schema: words[4],
            ..Self::default()
        };

        let mut i = 5usize;
        let mut current_func: Option<SpirvFunc> = None;
        let mut current_block: Option<SpirvBlock> = None;

        while i < words.len() {
            let header = words[i];
            let word_count = (header >> 16) as usize;
            let opcode = (header & 0xffff) as u16;
            if word_count == 0 || i + word_count > words.len() {
                return Err(format!(
                    "truncated or invalid instruction at word {i}: opcode={opcode}, count={word_count}"
                ));
            }
            let ops = &words[i + 1..i + word_count];

            match opcode {
                OP_EXT_INST_IMPORT if ops.len() >= 2 => {
                    let id = ops[0];
                    let (name, _) = decode_spirv_string(&ops[1..]);
                    if name == "GLSL.std.450" {
                        module.glsl_std_450_id = Some(id);
                    }
                    module.ext_inst_sets.push(ExtInstSet { id, name });
                }
                OP_ENTRY_POINT if ops.len() >= 3 => {
                    let model = ExecutionModel::from_u32(ops[0])
                        .ok_or_else(|| format!("unsupported execution model: {}", ops[0]))?;
                    let func_id = ops[1];
                    let (name, consumed) = decode_spirv_string(&ops[2..]);
                    let interface_vars = ops[2 + consumed..].to_vec();
                    module.entry_points.push(EntryPoint {
                        model,
                        func_id,
                        name,
                        interface_vars,
                    });
                }
                OP_EXECUTION_MODE | OP_EXECUTION_MODE_ID if ops.len() >= 2 => {
                    let ep_id = ops[0];
                    let mode = ops[1];
                    let mops = &ops[2..];
                    let parsed = match mode {
                        EXEC_MODE_LOCAL_SIZE if mops.len() >= 3 => Some(ExecutionMode::LocalSize {
                            x: mops[0],
                            y: mops[1],
                            z: mops[2],
                        }),
                        EXEC_MODE_LOCAL_SIZE_ID if mops.len() >= 3 => {
                            Some(ExecutionMode::LocalSizeId {
                                x_id: mops[0],
                                y_id: mops[1],
                                z_id: mops[2],
                            })
                        }
                        EXEC_MODE_ORIGIN_UPPER_LEFT => Some(ExecutionMode::OriginUpperLeft),
                        EXEC_MODE_DEPTH_REPLACING => Some(ExecutionMode::DepthReplacing),
                        EXEC_MODE_EARLY_FRAGMENT_TESTS => Some(ExecutionMode::EarlyFragmentTests),
                        _ => None,
                    };
                    if let Some(m) = parsed {
                        module.execution_modes.entry(ep_id).or_default().push(m);
                    }
                }
                OP_DECORATE if ops.len() >= 2 => {
                    module
                        .decorations
                        .entry(ops[0])
                        .or_default()
                        .apply(ops[1], &ops[2..]);
                }
                OP_MEMBER_DECORATE if ops.len() >= 3 => {
                    module
                        .member_decorations
                        .entry((ops[0], ops[1]))
                        .or_default()
                        .apply(ops[2], &ops[3..]);
                }
                OP_TYPE_VOID if !ops.is_empty() => {
                    module.types.insert(ops[0], SpirvType::Void);
                }
                OP_TYPE_BOOL if !ops.is_empty() => {
                    module.types.insert(ops[0], SpirvType::Bool);
                }
                OP_TYPE_INT if ops.len() >= 3 => {
                    module.types.insert(
                        ops[0],
                        SpirvType::Int {
                            width: ops[1],
                            signed: ops[2] != 0,
                        },
                    );
                }
                OP_TYPE_FLOAT if ops.len() >= 2 => {
                    module.types.insert(ops[0], SpirvType::Float { width: ops[1] });
                }
                OP_TYPE_VECTOR if ops.len() >= 3 => {
                    module.types.insert(
                        ops[0],
                        SpirvType::Vector {
                            elem: ops[1],
                            count: ops[2],
                        },
                    );
                }
                OP_TYPE_MATRIX if ops.len() >= 3 => {
                    module.types.insert(
                        ops[0],
                        SpirvType::Matrix {
                            col_type: ops[1],
                            cols: ops[2],
                        },
                    );
                }
                OP_TYPE_IMAGE if ops.len() >= 8 => {
                    module.types.insert(
                        ops[0],
                        SpirvType::Image {
                            sampled_type: ops[1],
                            dim: ops[2],
                            depth: ops[3],
                            arrayed: ops[4],
                            ms: ops[5],
                            sampled: ops[6],
                            format: ops[7],
                        },
                    );
                }
                OP_TYPE_SAMPLER if !ops.is_empty() => {
                    module.types.insert(ops[0], SpirvType::Sampler);
                }
                OP_TYPE_SAMPLED_IMAGE if ops.len() >= 2 => {
                    module
                        .types
                        .insert(ops[0], SpirvType::SampledImage { image_type: ops[1] });
                }
                OP_TYPE_ARRAY if ops.len() >= 3 => {
                    module.types.insert(
                        ops[0],
                        SpirvType::Array {
                            elem: ops[1],
                            len_id: ops[2],
                        },
                    );
                }
                OP_TYPE_RUNTIME_ARRAY if ops.len() >= 2 => {
                    module
                        .types
                        .insert(ops[0], SpirvType::RuntimeArray { elem: ops[1] });
                }
                OP_TYPE_STRUCT if !ops.is_empty() => {
                    module.types.insert(
                        ops[0],
                        SpirvType::Struct {
                            members: ops[1..].to_vec(),
                        },
                    );
                }
                OP_TYPE_POINTER if ops.len() >= 3 => {
                    module.types.insert(
                        ops[0],
                        SpirvType::Pointer {
                            storage_class: ops[1],
                            pointee: ops[2],
                        },
                    );
                }
                OP_TYPE_FUNCTION if ops.len() >= 2 => {
                    module.types.insert(
                        ops[0],
                        SpirvType::Function {
                            ret: ops[1],
                            params: ops[2..].to_vec(),
                        },
                    );
                }
                OP_UNDEF if ops.len() >= 2 => {
                    module.consts.insert(ops[1], SpirvConst::Undef(ops[0]));
                }
                OP_CONSTANT_TRUE if ops.len() >= 2 => {
                    module.consts.insert(ops[1], SpirvConst::Bool(true));
                }
                OP_CONSTANT_FALSE if ops.len() >= 2 => {
                    module.consts.insert(ops[1], SpirvConst::Bool(false));
                }
                OP_CONSTANT if ops.len() >= 3 => {
                    let lo = ops[2] as u64;
                    let hi = ops.get(3).copied().unwrap_or(0) as u64;
                    module.consts.insert(ops[1], SpirvConst::Scalar(lo | (hi << 32)));
                }
                OP_CONSTANT_COMPOSITE if ops.len() >= 2 => {
                    module
                        .consts
                        .insert(ops[1], SpirvConst::Composite(ops[2..].to_vec()));
                }
                OP_CONSTANT_NULL if ops.len() >= 2 => {
                    module.consts.insert(ops[1], SpirvConst::Null(ops[0]));
                }
                OP_SPEC_CONSTANT_TRUE | OP_SPEC_CONSTANT_FALSE if ops.len() >= 2 => {
                    let id = ops[1];
                    let spec_id = module.decorations.get(&id).and_then(|d| d.spec_id);
                    module.consts.insert(
                        id,
                        SpirvConst::SpecScalar {
                            spec_id,
                            default: if opcode == OP_SPEC_CONSTANT_TRUE { 1 } else { 0 },
                        },
                    );
                }
                OP_SPEC_CONSTANT if ops.len() >= 3 => {
                    let id = ops[1];
                    let lo = ops[2] as u64;
                    let hi = ops.get(3).copied().unwrap_or(0) as u64;
                    let spec_id = module.decorations.get(&id).and_then(|d| d.spec_id);
                    module.consts.insert(
                        id,
                        SpirvConst::SpecScalar {
                            spec_id,
                            default: lo | (hi << 32),
                        },
                    );
                }
                OP_VARIABLE if ops.len() >= 3 => {
                    let ptr_type_id = ops[0];
                    let id = ops[1];
                    let storage_class = ops[2];
                    let initializer = ops.get(3).copied();
                    let pointee_type_id = match module.types.get(&ptr_type_id) {
                        Some(SpirvType::Pointer { pointee, .. }) => *pointee,
                        _ => 0,
                    };
                    let var = SpirvVar {
                        id,
                        ptr_type_id,
                        pointee_type_id,
                        storage_class,
                        initializer,
                    };
                    if current_func.is_none() {
                        module.global_vars.push(var.clone());
                    }
                    module.vars.insert(id, var);
                    if let Some(ref mut blk) = current_block {
                        blk.insts.push(RawInst {
                            opcode,
                            words: ops.to_vec(),
                        });
                    }
                }
                OP_FUNCTION if ops.len() >= 4 => {
                    current_func = Some(SpirvFunc {
                        id: ops[1],
                        ret_type: ops[0],
                        param_ids: Vec::new(),
                        blocks: Vec::new(),
                    });
                    current_block = None;
                }
                OP_FUNCTION_PARAMETER if ops.len() >= 2 => {
                    if let Some(ref mut f) = current_func {
                        f.param_ids.push(ops[1]);
                    }
                }
                OP_LABEL if !ops.is_empty() => {
                    if let (Some(ref mut f), Some(blk)) = (&mut current_func, current_block.take()) {
                        f.blocks.push(blk);
                    }
                    current_block = Some(SpirvBlock {
                        label_id: ops[0],
                        insts: Vec::new(),
                    });
                }
                OP_FUNCTION_END => {
                    if let Some(mut f) = current_func.take() {
                        if let Some(blk) = current_block.take() {
                            f.blocks.push(blk);
                        }
                        module.functions.insert(f.id, f);
                    }
                }
                _ => {
                    if let Some(ref mut blk) = current_block {
                        blk.insts.push(RawInst {
                            opcode,
                            words: ops.to_vec(),
                        });
                    }
                }
            }

            i += word_count;
        }

        Ok(module)
    }

    pub fn type_byte_size(&self, type_id: u32) -> Option<u32> {
        match self.types.get(&type_id)? {
            SpirvType::Void | SpirvType::Sampler | SpirvType::Image { .. }
            | SpirvType::SampledImage { .. } | SpirvType::RuntimeArray { .. }
            | SpirvType::Function { .. } => None,
            SpirvType::Bool => Some(4),
            SpirvType::Int { width, .. } | SpirvType::Float { width } => Some(width / 8),
            SpirvType::Vector { elem, count } => Some(self.type_byte_size(*elem)? * count),
            SpirvType::Matrix { col_type, cols } => Some(self.type_byte_size(*col_type)? * cols),
            SpirvType::Array { elem, len_id } => {
                let len = self.resolve_const_u32(*len_id)?;
                let stride = self
                    .decorations
                    .get(&type_id)
                    .and_then(|d| d.array_stride)
                    .unwrap_or(self.type_byte_size(*elem)?);
                Some(stride * len)
            }
            SpirvType::Struct { members } => {
                let mut total = 0u32;
                for (idx, &m_ty) in members.iter().enumerate() {
                    let off = self
                        .member_decorations
                        .get(&(type_id, idx as u32))
                        .and_then(|d| d.offset)
                        .unwrap_or(total);
                    let sz = self.type_byte_size(m_ty).unwrap_or(0);
                    total = total.max(off + sz);
                }
                Some(total)
            }
            SpirvType::Pointer { .. } => Some(8),
        }
    }

    pub fn struct_member_offset(&self, struct_id: u32, member_idx: u32) -> Option<u32> {
        if let Some(off) = self
            .member_decorations
            .get(&(struct_id, member_idx))
            .and_then(|d| d.offset)
        {
            return Some(off);
        }
        let SpirvType::Struct { members } = self.types.get(&struct_id)? else {
            return None;
        };
        let mut off = 0u32;
        for (idx, &m_ty) in members.iter().enumerate() {
            if idx as u32 == member_idx {
                return Some(off);
            }
            off += self.type_byte_size(m_ty)?;
        }
        None
    }

    pub fn elem_scalar_count(&self, type_id: u32) -> Option<u32> {
        match self.types.get(&type_id)? {
            SpirvType::Bool | SpirvType::Int { .. } | SpirvType::Float { .. } => Some(1),
            SpirvType::Vector { count, .. } => Some(*count),
            SpirvType::Matrix { col_type, cols } => Some(self.elem_scalar_count(*col_type)? * cols),
            _ => None,
        }
    }

    pub fn resolve_const_u32(&self, id: u32) -> Option<u32> {
        match self.consts.get(&id)? {
            SpirvConst::Bool(b) => Some(*b as u32),
            SpirvConst::Scalar(v) | SpirvConst::SpecScalar { default: v, .. } => Some(*v as u32),
            SpirvConst::Null(_) => Some(0),
            _ => None,
        }
    }

    pub fn resolve_const_f32(&self, id: u32) -> Option<f32> {
        match self.consts.get(&id)? {
            SpirvConst::Scalar(v) | SpirvConst::SpecScalar { default: v, .. } => {
                Some(f32::from_bits(*v as u32))
            }
            SpirvConst::Null(_) => Some(0.0),
            _ => None,
        }
    }

    pub fn resolve_const_vec4_f32(&self, id: u32) -> Option<[f32; 4]> {
        match self.consts.get(&id)? {
            SpirvConst::Null(_) => Some([0.0; 4]),
            SpirvConst::Composite(elems) if elems.len() == 4 => Some([
                self.resolve_const_f32(elems[0])?,
                self.resolve_const_f32(elems[1])?,
                self.resolve_const_f32(elems[2])?,
                self.resolve_const_f32(elems[3])?,
            ]),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_shaders::{
        build_spirv_control_flow_cs, build_spirv_discard_depth_fs, build_spirv_vkcube_fs,
        build_spirv_vkcube_vs,
    };

    #[test]
    fn test_parse_all_gaming_shaders() {
        let vs = SpirvModule::parse(&build_spirv_vkcube_vs()).expect("vkcube VS parse");
        assert_eq!(vs.entry_points[0].model, ExecutionModel::Vertex);
        assert_eq!(vs.entry_points[0].name, "main");
        assert!(vs.functions.contains_key(&vs.entry_points[0].func_id));

        let fs = SpirvModule::parse(&build_spirv_vkcube_fs()).expect("vkcube FS parse");
        assert_eq!(fs.entry_points[0].model, ExecutionModel::Fragment);
        assert!(fs.glsl_std_450_id.is_some());

        let cs = SpirvModule::parse(&build_spirv_control_flow_cs(64)).expect("cf CS parse");
        assert_eq!(cs.entry_points[0].model, ExecutionModel::GLCompute);
        let f = &cs.functions[&cs.entry_points[0].func_id];
        assert!(f.blocks.len() >= 8);

        let discard = SpirvModule::parse(&build_spirv_discard_depth_fs()).expect("discard FS parse");
        assert_eq!(discard.entry_points[0].model, ExecutionModel::Fragment);
    }
}
