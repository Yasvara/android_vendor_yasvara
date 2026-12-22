//! Real-world 3D gaming SPIR-V 1.3 test shaders and CPU reference evaluators
//! for Adreno 825 (POCO F7) validation.
//!
//! Zero external crates (`std`/`core` only, Rust 2021).

#![allow(dead_code)]

use crate::SPIRV_MAGIC;

const SPIRV_VERSION_1_3: u32 = 0x0001_0300;
const CAP_SHADER: u32 = 1;
const ADDR_MODEL_LOGICAL: u32 = 0;
const MEM_MODEL_GLSL450: u32 = 1;

const EXEC_MODEL_VERTEX: u32 = 0;
const EXEC_MODEL_FRAGMENT: u32 = 4;
const EXEC_MODEL_GL_COMPUTE: u32 = 5;

const EXEC_MODE_ORIGIN_UPPER_LEFT: u32 = 7;
const EXEC_MODE_LOCAL_SIZE: u32 = 17;

const SC_UNIFORM_CONSTANT: u32 = 0;
const SC_INPUT: u32 = 1;
const SC_UNIFORM: u32 = 2;
const SC_OUTPUT: u32 = 3;
const SC_PUSH_CONSTANT: u32 = 9;
const SC_STORAGE_BUFFER: u32 = 12;

const DEC_BLOCK: u32 = 2;
const DEC_COL_MAJOR: u32 = 5;
const DEC_ARRAY_STRIDE: u32 = 6;
const DEC_MATRIX_STRIDE: u32 = 7;
const DEC_BUILTIN: u32 = 11;
const DEC_LOCATION: u32 = 30;
const DEC_BINDING: u32 = 33;
const DEC_DESCRIPTOR_SET: u32 = 34;
const DEC_OFFSET: u32 = 35;

const BUILTIN_POSITION: u32 = 0;
const BUILTIN_GLOBAL_INVOCATION_ID: u32 = 28;

const OP_NAME: u16 = 5;
const OP_EXT_INST_IMPORT: u16 = 11;
const OP_EXT_INST: u16 = 12;
const OP_MEMORY_MODEL: u16 = 14;
const OP_ENTRY_POINT: u16 = 15;
const OP_EXECUTION_MODE: u16 = 16;
const OP_CAPABILITY: u16 = 17;
const OP_TYPE_VOID: u16 = 19;
const OP_TYPE_BOOL: u16 = 20;
const OP_TYPE_INT: u16 = 21;
const OP_TYPE_FLOAT: u16 = 22;
const OP_TYPE_VECTOR: u16 = 23;
const OP_TYPE_MATRIX: u16 = 24;
const OP_TYPE_IMAGE: u16 = 25;
const OP_TYPE_SAMPLED_IMAGE: u16 = 27;
const OP_TYPE_RUNTIME_ARRAY: u16 = 29;
const OP_TYPE_STRUCT: u16 = 30;
const OP_TYPE_POINTER: u16 = 32;
const OP_TYPE_FUNCTION: u16 = 33;
const OP_CONSTANT: u16 = 43;
const OP_CONSTANT_COMPOSITE: u16 = 44;
const OP_FUNCTION: u16 = 54;
const OP_FUNCTION_END: u16 = 56;
const OP_VARIABLE: u16 = 59;
const OP_LOAD: u16 = 61;
const OP_STORE: u16 = 62;
const OP_ACCESS_CHAIN: u16 = 65;
const OP_DECORATE: u16 = 71;
const OP_MEMBER_DECORATE: u16 = 72;
const OP_COMPOSITE_CONSTRUCT: u16 = 80;
const OP_COMPOSITE_EXTRACT: u16 = 81;
const OP_IMAGE_SAMPLE_IMPLICIT_LOD: u16 = 87;
const OP_CONVERT_U_TO_F: u16 = 112;
const OP_IADD: u16 = 128;
const OP_FADD: u16 = 129;
const OP_FMUL: u16 = 133;
const OP_VECTOR_TIMES_SCALAR: u16 = 142;
const OP_MATRIX_TIMES_VECTOR: u16 = 145;
const OP_DOT: u16 = 148;
const OP_IEQUAL: u16 = 170;
const OP_S_LESS_THAN: u16 = 177;
const OP_F_ORD_LESS_THAN: u16 = 184;
const OP_BITWISE_AND: u16 = 199;
const OP_PHI: u16 = 245;
const OP_LOOP_MERGE: u16 = 246;
const OP_SELECTION_MERGE: u16 = 247;
const OP_LABEL: u16 = 248;
const OP_BRANCH: u16 = 249;
const OP_BRANCH_CONDITIONAL: u16 = 250;
const OP_KILL: u16 = 252;
const OP_RETURN: u16 = 253;

const GLSL_SQRT: u32 = 31;
const GLSL_FMAX: u32 = 40;
const GLSL_FCLAMP: u32 = 43;
const GLSL_FMIX: u32 = 46;
const GLSL_NORMALIZE: u32 = 69;

/// Minimal reusable SPIR-V 1.3 binary builder.
pub struct SpvBuilder {
    words: Vec<u32>,
    next_id: u32,
}

impl SpvBuilder {
    pub fn new() -> Self {
        Self {
            words: vec![SPIRV_MAGIC, SPIRV_VERSION_1_3, 0, 1, 0],
            next_id: 1,
        }
    }

    pub fn alloc_id(&mut self) -> u32 {
        let id = self.next_id;
        self.next_id = self.next_id.checked_add(1).expect("SPIR-V ID overflow");
        id
    }

    pub fn op(&mut self, opcode: u16, operands: &[u32]) {
        let wc = (operands.len() + 1) as u32;
        self.words.push((wc << 16) | (opcode as u32));
        self.words.extend_from_slice(operands);
    }

    pub fn op_str(&mut self, opcode: u16, prefix_words: &[u32], name: &str) {
        let mut ops = Vec::with_capacity(prefix_words.len() + (name.len() / 4) + 1);
        ops.extend_from_slice(prefix_words);
        let mut bytes = name.as_bytes().to_vec();
        bytes.push(0);
        while bytes.len() % 4 != 0 {
            bytes.push(0);
        }
        for chunk in bytes.chunks_exact(4) {
            ops.push(u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]));
        }
        self.op(opcode, &ops);
    }

    fn entry_point(&mut self, exec_model: u32, func_id: u32, name: &str, interface: &[u32]) {
        let mut ops = vec![exec_model, func_id];
        let mut bytes = name.as_bytes().to_vec();
        bytes.push(0);
        while bytes.len() % 4 != 0 {
            bytes.push(0);
        }
        for chunk in bytes.chunks_exact(4) {
            ops.push(u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]));
        }
        ops.extend_from_slice(interface);
        self.op(OP_ENTRY_POINT, &ops);
    }

    pub fn finish(mut self) -> Vec<u32> {
        self.words[3] = self.next_id;
        self.words
    }
}

impl Default for SpvBuilder {
    fn default() -> Self {
        Self::new()
    }
}

/// 1. 3D Vertex Shader (vkcube-style): VFD inputs (pos, normal, uv) + mat4 mvp push constant.
pub fn build_spirv_vkcube_vs() -> Vec<u32> {
    let mut b = SpvBuilder::new();
    let main_fn = b.alloc_id();
    let in_pos = b.alloc_id();
    let in_normal = b.alloc_id();
    let in_uv = b.alloc_id();
    let out_pos = b.alloc_id();
    let out_normal = b.alloc_id();
    let out_uv = b.alloc_id();
    let push_var = b.alloc_id();

    let t_void = b.alloc_id();
    let t_fn = b.alloc_id();
    let t_int = b.alloc_id();
    let t_f32 = b.alloc_id();
    let t_vec2 = b.alloc_id();
    let t_vec3 = b.alloc_id();
    let t_vec4 = b.alloc_id();
    let t_mat4 = b.alloc_id();
    let t_push_struct = b.alloc_id();
    let t_ptr_in_vec3 = b.alloc_id();
    let t_ptr_in_vec2 = b.alloc_id();
    let t_ptr_out_vec4 = b.alloc_id();
    let t_ptr_out_vec3 = b.alloc_id();
    let t_ptr_out_vec2 = b.alloc_id();
    let t_ptr_push_struct = b.alloc_id();
    let t_ptr_push_mat4 = b.alloc_id();

    let c_i0 = b.alloc_id();
    let c_f1 = b.alloc_id();

    b.op(OP_CAPABILITY, &[CAP_SHADER]);
    b.op(OP_MEMORY_MODEL, &[ADDR_MODEL_LOGICAL, MEM_MODEL_GLSL450]);
    b.entry_point(
        EXEC_MODEL_VERTEX,
        main_fn,
        "main",
        &[in_pos, in_normal, in_uv, out_pos, out_normal, out_uv],
    );
    b.op_str(OP_NAME, &[main_fn], "main");

    b.op(OP_DECORATE, &[in_pos, DEC_LOCATION, 0]);
    b.op(OP_DECORATE, &[in_normal, DEC_LOCATION, 1]);
    b.op(OP_DECORATE, &[in_uv, DEC_LOCATION, 2]);
    b.op(OP_DECORATE, &[out_pos, DEC_BUILTIN, BUILTIN_POSITION]);
    b.op(OP_DECORATE, &[out_normal, DEC_LOCATION, 0]);
    b.op(OP_DECORATE, &[out_uv, DEC_LOCATION, 1]);
    b.op(OP_DECORATE, &[t_push_struct, DEC_BLOCK]);
    b.op(OP_MEMBER_DECORATE, &[t_push_struct, 0, DEC_OFFSET, 0]);
    b.op(OP_MEMBER_DECORATE, &[t_push_struct, 0, DEC_COL_MAJOR]);
    b.op(OP_MEMBER_DECORATE, &[t_push_struct, 0, DEC_MATRIX_STRIDE, 16]);

    b.op(OP_TYPE_VOID, &[t_void]);
    b.op(OP_TYPE_FUNCTION, &[t_fn, t_void]);
    b.op(OP_TYPE_INT, &[t_int, 32, 1]);
    b.op(OP_TYPE_FLOAT, &[t_f32, 32]);
    b.op(OP_TYPE_VECTOR, &[t_vec2, t_f32, 2]);
    b.op(OP_TYPE_VECTOR, &[t_vec3, t_f32, 3]);
    b.op(OP_TYPE_VECTOR, &[t_vec4, t_f32, 4]);
    b.op(OP_TYPE_MATRIX, &[t_mat4, t_vec4, 4]);
    b.op(OP_TYPE_STRUCT, &[t_push_struct, t_mat4]);

    b.op(OP_TYPE_POINTER, &[t_ptr_in_vec3, SC_INPUT, t_vec3]);
    b.op(OP_TYPE_POINTER, &[t_ptr_in_vec2, SC_INPUT, t_vec2]);
    b.op(OP_TYPE_POINTER, &[t_ptr_out_vec4, SC_OUTPUT, t_vec4]);
    b.op(OP_TYPE_POINTER, &[t_ptr_out_vec3, SC_OUTPUT, t_vec3]);
    b.op(OP_TYPE_POINTER, &[t_ptr_out_vec2, SC_OUTPUT, t_vec2]);
    b.op(OP_TYPE_POINTER, &[t_ptr_push_struct, SC_PUSH_CONSTANT, t_push_struct]);
    b.op(OP_TYPE_POINTER, &[t_ptr_push_mat4, SC_PUSH_CONSTANT, t_mat4]);

    b.op(OP_CONSTANT, &[t_int, c_i0, 0]);
    b.op(OP_CONSTANT, &[t_f32, c_f1, 1.0f32.to_bits()]);

    b.op(OP_VARIABLE, &[t_ptr_in_vec3, in_pos, SC_INPUT]);
    b.op(OP_VARIABLE, &[t_ptr_in_vec3, in_normal, SC_INPUT]);
    b.op(OP_VARIABLE, &[t_ptr_in_vec2, in_uv, SC_INPUT]);
    b.op(OP_VARIABLE, &[t_ptr_out_vec4, out_pos, SC_OUTPUT]);
    b.op(OP_VARIABLE, &[t_ptr_out_vec3, out_normal, SC_OUTPUT]);
    b.op(OP_VARIABLE, &[t_ptr_out_vec2, out_uv, SC_OUTPUT]);
    b.op(OP_VARIABLE, &[t_ptr_push_struct, push_var, SC_PUSH_CONSTANT]);

    let lbl = b.alloc_id();
    let v_pos = b.alloc_id();
    let px = b.alloc_id();
    let py = b.alloc_id();
    let pz = b.alloc_id();
    let v_pos4 = b.alloc_id();
    let mvp_ptr = b.alloc_id();
    let v_mvp = b.alloc_id();
    let v_clip = b.alloc_id();
    let v_nrm = b.alloc_id();
    let v_uv = b.alloc_id();

    b.op(OP_FUNCTION, &[t_void, main_fn, 0, t_fn]);
    b.op(OP_LABEL, &[lbl]);
    b.op(OP_LOAD, &[t_vec3, v_pos, in_pos]);
    b.op(OP_COMPOSITE_EXTRACT, &[t_f32, px, v_pos, 0]);
    b.op(OP_COMPOSITE_EXTRACT, &[t_f32, py, v_pos, 1]);
    b.op(OP_COMPOSITE_EXTRACT, &[t_f32, pz, v_pos, 2]);
    b.op(OP_COMPOSITE_CONSTRUCT, &[t_vec4, v_pos4, px, py, pz, c_f1]);
    b.op(OP_ACCESS_CHAIN, &[t_ptr_push_mat4, mvp_ptr, push_var, c_i0]);
    b.op(OP_LOAD, &[t_mat4, v_mvp, mvp_ptr]);
    b.op(OP_MATRIX_TIMES_VECTOR, &[t_vec4, v_clip, v_mvp, v_pos4]);
    b.op(OP_STORE, &[out_pos, v_clip]);
    b.op(OP_LOAD, &[t_vec3, v_nrm, in_normal]);
    b.op(OP_STORE, &[out_normal, v_nrm]);
    b.op(OP_LOAD, &[t_vec2, v_uv, in_uv]);
    b.op(OP_STORE, &[out_uv, v_uv]);
    b.op(OP_RETURN, &[]);
    b.op(OP_FUNCTION_END, &[]);
    b.finish()
}

/// 2. 3D Fragment Shader (vkcube-style): CombinedImageSampler + Lambertian lighting.
pub fn build_spirv_vkcube_fs() -> Vec<u32> {
    let mut b = SpvBuilder::new();
    let glsl = b.alloc_id();
    let main_fn = b.alloc_id();
    let in_normal = b.alloc_id();
    let in_uv = b.alloc_id();
    let out_color = b.alloc_id();
    let tex_sampler = b.alloc_id();

    let t_void = b.alloc_id();
    let t_fn = b.alloc_id();
    let t_f32 = b.alloc_id();
    let t_vec2 = b.alloc_id();
    let t_vec3 = b.alloc_id();
    let t_vec4 = b.alloc_id();
    let t_image = b.alloc_id();
    let t_sampled_image = b.alloc_id();
    let t_ptr_in_vec3 = b.alloc_id();
    let t_ptr_in_vec2 = b.alloc_id();
    let t_ptr_out_vec4 = b.alloc_id();
    let t_ptr_sampler = b.alloc_id();

    let c_zero = b.alloc_id();
    let c_ambient = b.alloc_id();
    let c_l = b.alloc_id();
    let c_light_dir = b.alloc_id();

    b.op(OP_CAPABILITY, &[CAP_SHADER]);
    b.op_str(OP_EXT_INST_IMPORT, &[glsl], "GLSL.std.450");
    b.op(OP_MEMORY_MODEL, &[ADDR_MODEL_LOGICAL, MEM_MODEL_GLSL450]);
    b.entry_point(EXEC_MODEL_FRAGMENT, main_fn, "main", &[in_normal, in_uv, out_color]);
    b.op(OP_EXECUTION_MODE, &[main_fn, EXEC_MODE_ORIGIN_UPPER_LEFT]);

    b.op(OP_DECORATE, &[in_normal, DEC_LOCATION, 0]);
    b.op(OP_DECORATE, &[in_uv, DEC_LOCATION, 1]);
    b.op(OP_DECORATE, &[out_color, DEC_LOCATION, 0]);
    b.op(OP_DECORATE, &[tex_sampler, DEC_DESCRIPTOR_SET, 0]);
    b.op(OP_DECORATE, &[tex_sampler, DEC_BINDING, 0]);

    b.op(OP_TYPE_VOID, &[t_void]);
    b.op(OP_TYPE_FUNCTION, &[t_fn, t_void]);
    b.op(OP_TYPE_FLOAT, &[t_f32, 32]);
    b.op(OP_TYPE_VECTOR, &[t_vec2, t_f32, 2]);
    b.op(OP_TYPE_VECTOR, &[t_vec3, t_f32, 3]);
    b.op(OP_TYPE_VECTOR, &[t_vec4, t_f32, 4]);
    b.op(OP_TYPE_IMAGE, &[t_image, t_f32, 1, 0, 0, 0, 1, 0]);
    b.op(OP_TYPE_SAMPLED_IMAGE, &[t_sampled_image, t_image]);

    b.op(OP_TYPE_POINTER, &[t_ptr_in_vec3, SC_INPUT, t_vec3]);
    b.op(OP_TYPE_POINTER, &[t_ptr_in_vec2, SC_INPUT, t_vec2]);
    b.op(OP_TYPE_POINTER, &[t_ptr_out_vec4, SC_OUTPUT, t_vec4]);
    b.op(OP_TYPE_POINTER, &[t_ptr_sampler, SC_UNIFORM_CONSTANT, t_sampled_image]);

    b.op(OP_CONSTANT, &[t_f32, c_zero, 0.0f32.to_bits()]);
    b.op(OP_CONSTANT, &[t_f32, c_ambient, 0.15f32.to_bits()]);
    b.op(OP_CONSTANT, &[t_f32, c_l, 0.57735027f32.to_bits()]);
    b.op(OP_CONSTANT_COMPOSITE, &[t_vec3, c_light_dir, c_l, c_l, c_l]);

    b.op(OP_VARIABLE, &[t_ptr_in_vec3, in_normal, SC_INPUT]);
    b.op(OP_VARIABLE, &[t_ptr_in_vec2, in_uv, SC_INPUT]);
    b.op(OP_VARIABLE, &[t_ptr_out_vec4, out_color, SC_OUTPUT]);
    b.op(OP_VARIABLE, &[t_ptr_sampler, tex_sampler, SC_UNIFORM_CONSTANT]);

    let lbl = b.alloc_id();
    let v_n_raw = b.alloc_id();
    let v_n = b.alloc_id();
    let v_ndotl = b.alloc_id();
    let v_diff = b.alloc_id();
    let v_lit = b.alloc_id();
    let v_uv = b.alloc_id();
    let v_samp = b.alloc_id();
    let v_tex = b.alloc_id();
    let tx = b.alloc_id();
    let ty = b.alloc_id();
    let tz = b.alloc_id();
    let ta = b.alloc_id();
    let v_rgb = b.alloc_id();
    let v_rgb_lit = b.alloc_id();
    let lr = b.alloc_id();
    let lg = b.alloc_id();
    let lb = b.alloc_id();
    let v_final = b.alloc_id();

    b.op(OP_FUNCTION, &[t_void, main_fn, 0, t_fn]);
    b.op(OP_LABEL, &[lbl]);
    b.op(OP_LOAD, &[t_vec3, v_n_raw, in_normal]);
    b.op(OP_EXT_INST, &[t_vec3, v_n, glsl, GLSL_NORMALIZE, v_n_raw]);
    b.op(OP_DOT, &[t_f32, v_ndotl, v_n, c_light_dir]);
    b.op(OP_EXT_INST, &[t_f32, v_diff, glsl, GLSL_FMAX, v_ndotl, c_zero]);
    b.op(OP_FADD, &[t_f32, v_lit, v_diff, c_ambient]);
    b.op(OP_LOAD, &[t_vec2, v_uv, in_uv]);
    b.op(OP_LOAD, &[t_sampled_image, v_samp, tex_sampler]);
    b.op(OP_IMAGE_SAMPLE_IMPLICIT_LOD, &[t_vec4, v_tex, v_samp, v_uv]);
    b.op(OP_COMPOSITE_EXTRACT, &[t_f32, tx, v_tex, 0]);
    b.op(OP_COMPOSITE_EXTRACT, &[t_f32, ty, v_tex, 1]);
    b.op(OP_COMPOSITE_EXTRACT, &[t_f32, tz, v_tex, 2]);
    b.op(OP_COMPOSITE_EXTRACT, &[t_f32, ta, v_tex, 3]);
    b.op(OP_COMPOSITE_CONSTRUCT, &[t_vec3, v_rgb, tx, ty, tz]);
    b.op(OP_VECTOR_TIMES_SCALAR, &[t_vec3, v_rgb_lit, v_rgb, v_lit]);
    b.op(OP_COMPOSITE_EXTRACT, &[t_f32, lr, v_rgb_lit, 0]);
    b.op(OP_COMPOSITE_EXTRACT, &[t_f32, lg, v_rgb_lit, 1]);
    b.op(OP_COMPOSITE_EXTRACT, &[t_f32, lb, v_rgb_lit, 2]);
    b.op(OP_COMPOSITE_CONSTRUCT, &[t_vec4, v_final, lr, lg, lb, ta]);
    b.op(OP_STORE, &[out_color, v_final]);
    b.op(OP_RETURN, &[]);
    b.op(OP_FUNCTION_END, &[]);
    b.finish()
}

/// 3. Compute Shader with `OpLoopMerge` + `OpPhi` + `OpSelectionMerge` + `GLSL.std.450`.
pub fn build_spirv_control_flow_cs(local_x: u32) -> Vec<u32> {
    let mut b = SpvBuilder::new();
    let glsl = b.alloc_id();
    let main_fn = b.alloc_id();
    let in_gid = b.alloc_id();
    let ssbo_var = b.alloc_id();

    let t_void = b.alloc_id();
    let t_bool = b.alloc_id();
    let t_u32 = b.alloc_id();
    let t_i32 = b.alloc_id();
    let t_f32 = b.alloc_id();
    let t_uvec3 = b.alloc_id();
    let t_fn = b.alloc_id();
    let t_rt_arr = b.alloc_id();
    let t_ssbo_struct = b.alloc_id();
    let t_ptr_in_uvec3 = b.alloc_id();
    let t_ptr_ssbo_struct = b.alloc_id();
    let t_ptr_ssbo_f32 = b.alloc_id();

    let c_u0 = b.alloc_id();
    let c_u1 = b.alloc_id();
    let c_i0 = b.alloc_id();
    let c_i1 = b.alloc_id();
    let c_i4 = b.alloc_id();
    let c_f0 = b.alloc_id();
    let c_f_half = b.alloc_id();
    let c_f100 = b.alloc_id();

    b.op(OP_CAPABILITY, &[CAP_SHADER]);
    b.op_str(OP_EXT_INST_IMPORT, &[glsl], "GLSL.std.450");
    b.op(OP_MEMORY_MODEL, &[ADDR_MODEL_LOGICAL, MEM_MODEL_GLSL450]);
    b.entry_point(EXEC_MODEL_GL_COMPUTE, main_fn, "main", &[in_gid]);
    b.op(OP_EXECUTION_MODE, &[main_fn, EXEC_MODE_LOCAL_SIZE, local_x.max(1), 1, 1]);

    b.op(OP_DECORATE, &[in_gid, DEC_BUILTIN, BUILTIN_GLOBAL_INVOCATION_ID]);
    b.op(OP_DECORATE, &[t_rt_arr, DEC_ARRAY_STRIDE, 4]);
    b.op(OP_DECORATE, &[t_ssbo_struct, DEC_BLOCK]);
    b.op(OP_MEMBER_DECORATE, &[t_ssbo_struct, 0, DEC_OFFSET, 0]);
    b.op(OP_DECORATE, &[ssbo_var, DEC_DESCRIPTOR_SET, 0]);
    b.op(OP_DECORATE, &[ssbo_var, DEC_BINDING, 0]);

    b.op(OP_TYPE_VOID, &[t_void]);
    b.op(OP_TYPE_BOOL, &[t_bool]);
    b.op(OP_TYPE_INT, &[t_u32, 32, 0]);
    b.op(OP_TYPE_INT, &[t_i32, 32, 1]);
    b.op(OP_TYPE_FLOAT, &[t_f32, 32]);
    b.op(OP_TYPE_VECTOR, &[t_uvec3, t_u32, 3]);
    b.op(OP_TYPE_FUNCTION, &[t_fn, t_void]);
    b.op(OP_TYPE_RUNTIME_ARRAY, &[t_rt_arr, t_f32]);
    b.op(OP_TYPE_STRUCT, &[t_ssbo_struct, t_rt_arr]);
    b.op(OP_TYPE_POINTER, &[t_ptr_in_uvec3, SC_INPUT, t_uvec3]);
    b.op(OP_TYPE_POINTER, &[t_ptr_ssbo_struct, SC_STORAGE_BUFFER, t_ssbo_struct]);
    b.op(OP_TYPE_POINTER, &[t_ptr_ssbo_f32, SC_STORAGE_BUFFER, t_f32]);

    b.op(OP_CONSTANT, &[t_u32, c_u0, 0]);
    b.op(OP_CONSTANT, &[t_u32, c_u1, 1]);
    b.op(OP_CONSTANT, &[t_i32, c_i0, 0]);
    b.op(OP_CONSTANT, &[t_i32, c_i1, 1]);
    b.op(OP_CONSTANT, &[t_i32, c_i4, 4]);
    b.op(OP_CONSTANT, &[t_f32, c_f0, 0.0f32.to_bits()]);
    b.op(OP_CONSTANT, &[t_f32, c_f_half, 0.5f32.to_bits()]);
    b.op(OP_CONSTANT, &[t_f32, c_f100, 100.0f32.to_bits()]);

    b.op(OP_VARIABLE, &[t_ptr_in_uvec3, in_gid, SC_INPUT]);
    b.op(OP_VARIABLE, &[t_ptr_ssbo_struct, ssbo_var, SC_STORAGE_BUFFER]);

    let lbl_entry = b.alloc_id();
    let lbl_loop_hdr = b.alloc_id();
    let lbl_loop_body = b.alloc_id();
    let lbl_loop_cont = b.alloc_id();
    let lbl_loop_merge = b.alloc_id();
    let lbl_if_then = b.alloc_id();
    let lbl_if_else = b.alloc_id();
    let lbl_if_merge = b.alloc_id();

    let v_gid = b.alloc_id();
    let v_idx = b.alloc_id();
    let v_base_f = b.alloc_id();
    let v_phi_i = b.alloc_id();
    let v_phi_acc = b.alloc_id();
    let v_cond_loop = b.alloc_id();
    let v_i_f = b.alloc_id();
    let v_term = b.alloc_id();
    let v_acc_next = b.alloc_id();
    let v_i_next = b.alloc_id();
    let v_parity = b.alloc_id();
    let v_is_even = b.alloc_id();
    let v_max0 = b.alloc_id();
    let v_even_val = b.alloc_id();
    let v_odd_val = b.alloc_id();
    let v_selected = b.alloc_id();
    let v_clamped = b.alloc_id();
    let v_out_ptr = b.alloc_id();

    b.op(OP_FUNCTION, &[t_void, main_fn, 0, t_fn]);
    b.op(OP_LABEL, &[lbl_entry]);
    b.op(OP_LOAD, &[t_uvec3, v_gid, in_gid]);
    b.op(OP_COMPOSITE_EXTRACT, &[t_u32, v_idx, v_gid, 0]);
    b.op(OP_CONVERT_U_TO_F, &[t_f32, v_base_f, v_idx]);
    b.op(OP_BRANCH, &[lbl_loop_hdr]);

    b.op(OP_LABEL, &[lbl_loop_hdr]);
    b.op(OP_PHI, &[t_i32, v_phi_i, c_i0, lbl_entry, v_i_next, lbl_loop_cont]);
    b.op(OP_PHI, &[t_f32, v_phi_acc, c_f0, lbl_entry, v_acc_next, lbl_loop_cont]);
    b.op(OP_S_LESS_THAN, &[t_bool, v_cond_loop, v_phi_i, c_i4]);
    b.op(OP_LOOP_MERGE, &[lbl_loop_merge, lbl_loop_cont, 0]);
    b.op(OP_BRANCH_CONDITIONAL, &[v_cond_loop, lbl_loop_body, lbl_loop_merge]);

    b.op(OP_LABEL, &[lbl_loop_body]);
    b.op(OP_CONVERT_U_TO_F, &[t_f32, v_i_f, v_phi_i]);
    b.op(OP_FADD, &[t_f32, v_term, v_base_f, v_i_f]);
    b.op(OP_FADD, &[t_f32, v_acc_next, v_phi_acc, v_term]);
    b.op(OP_BRANCH, &[lbl_loop_cont]);

    b.op(OP_LABEL, &[lbl_loop_cont]);
    b.op(OP_IADD, &[t_i32, v_i_next, v_phi_i, c_i1]);
    b.op(OP_BRANCH, &[lbl_loop_hdr]);

    b.op(OP_LABEL, &[lbl_loop_merge]);
    b.op(OP_BITWISE_AND, &[t_u32, v_parity, v_idx, c_u1]);
    b.op(OP_IEQUAL, &[t_bool, v_is_even, v_parity, c_u0]);
    b.op(OP_SELECTION_MERGE, &[lbl_if_merge, 0]);
    b.op(OP_BRANCH_CONDITIONAL, &[v_is_even, lbl_if_then, lbl_if_else]);

    b.op(OP_LABEL, &[lbl_if_then]);
    b.op(OP_EXT_INST, &[t_f32, v_max0, glsl, GLSL_FMAX, v_phi_acc, c_f0]);
    b.op(OP_EXT_INST, &[t_f32, v_even_val, glsl, GLSL_SQRT, v_max0]);
    b.op(OP_BRANCH, &[lbl_if_merge]);

    b.op(OP_LABEL, &[lbl_if_else]);
    b.op(OP_FMUL, &[t_f32, v_odd_val, v_phi_acc, c_f_half]);
    b.op(OP_BRANCH, &[lbl_if_merge]);

    b.op(OP_LABEL, &[lbl_if_merge]);
    b.op(OP_PHI, &[t_f32, v_selected, v_even_val, lbl_if_then, v_odd_val, lbl_if_else]);
    b.op(OP_EXT_INST, &[t_f32, v_clamped, glsl, GLSL_FCLAMP, v_selected, c_f0, c_f100]);
    b.op(OP_ACCESS_CHAIN, &[t_ptr_ssbo_f32, v_out_ptr, ssbo_var, c_i0, v_idx]);
    b.op(OP_STORE, &[v_out_ptr, v_clamped]);
    b.op(OP_RETURN, &[]);
    b.op(OP_FUNCTION_END, &[]);
    b.finish()
}

/// 4. Fragment Shader with `OpSelectionMerge` + `OpKill` + `GLSL.std.450` `FMix`.
pub fn build_spirv_discard_depth_fs() -> Vec<u32> {
    let mut b = SpvBuilder::new();
    let glsl = b.alloc_id();
    let main_fn = b.alloc_id();
    let in_uv = b.alloc_id();
    let out_color = b.alloc_id();

    let t_void = b.alloc_id();
    let t_bool = b.alloc_id();
    let t_f32 = b.alloc_id();
    let t_vec2 = b.alloc_id();
    let t_vec4 = b.alloc_id();
    let t_fn = b.alloc_id();
    let t_ptr_in_vec2 = b.alloc_id();
    let t_ptr_out_vec4 = b.alloc_id();

    let c_0_1 = b.alloc_id();
    let c_0_2 = b.alloc_id();
    let c_0_9 = b.alloc_id();
    let c_0_95 = b.alloc_id();
    let c_0_35 = b.alloc_id();
    let c_1_0 = b.alloc_id();
    let c_thresh = b.alloc_id();
    let c_col_a = b.alloc_id();
    let c_col_b = b.alloc_id();

    b.op(OP_CAPABILITY, &[CAP_SHADER]);
    b.op_str(OP_EXT_INST_IMPORT, &[glsl], "GLSL.std.450");
    b.op(OP_MEMORY_MODEL, &[ADDR_MODEL_LOGICAL, MEM_MODEL_GLSL450]);
    b.entry_point(EXEC_MODEL_FRAGMENT, main_fn, "main", &[in_uv, out_color]);
    b.op(OP_EXECUTION_MODE, &[main_fn, EXEC_MODE_ORIGIN_UPPER_LEFT]);

    b.op(OP_DECORATE, &[in_uv, DEC_LOCATION, 0]);
    b.op(OP_DECORATE, &[out_color, DEC_LOCATION, 0]);

    b.op(OP_TYPE_VOID, &[t_void]);
    b.op(OP_TYPE_BOOL, &[t_bool]);
    b.op(OP_TYPE_FLOAT, &[t_f32, 32]);
    b.op(OP_TYPE_VECTOR, &[t_vec2, t_f32, 2]);
    b.op(OP_TYPE_VECTOR, &[t_vec4, t_f32, 4]);
    b.op(OP_TYPE_FUNCTION, &[t_fn, t_void]);
    b.op(OP_TYPE_POINTER, &[t_ptr_in_vec2, SC_INPUT, t_vec2]);
    b.op(OP_TYPE_POINTER, &[t_ptr_out_vec4, SC_OUTPUT, t_vec4]);

    b.op(OP_CONSTANT, &[t_f32, c_0_1, 0.1f32.to_bits()]);
    b.op(OP_CONSTANT, &[t_f32, c_0_2, 0.2f32.to_bits()]);
    b.op(OP_CONSTANT, &[t_f32, c_0_9, 0.9f32.to_bits()]);
    b.op(OP_CONSTANT, &[t_f32, c_0_95, 0.95f32.to_bits()]);
    b.op(OP_CONSTANT, &[t_f32, c_0_35, 0.35f32.to_bits()]);
    b.op(OP_CONSTANT, &[t_f32, c_1_0, 1.0f32.to_bits()]);
    b.op(OP_CONSTANT, &[t_f32, c_thresh, 0.25f32.to_bits()]);
    b.op(OP_CONSTANT_COMPOSITE, &[t_vec4, c_col_a, c_0_1, c_0_2, c_0_9, c_1_0]);
    b.op(OP_CONSTANT_COMPOSITE, &[t_vec4, c_col_b, c_0_95, c_0_35, c_0_1, c_1_0]);

    b.op(OP_VARIABLE, &[t_ptr_in_vec2, in_uv, SC_INPUT]);
    b.op(OP_VARIABLE, &[t_ptr_out_vec4, out_color, SC_OUTPUT]);

    let lbl_entry = b.alloc_id();
    let lbl_kill = b.alloc_id();
    let lbl_keep = b.alloc_id();
    let v_uv = b.alloc_id();
    let v_u = b.alloc_id();
    let v_v = b.alloc_id();
    let v_discard = b.alloc_id();
    let v_splat = b.alloc_id();
    let v_col = b.alloc_id();

    b.op(OP_FUNCTION, &[t_void, main_fn, 0, t_fn]);
    b.op(OP_LABEL, &[lbl_entry]);
    b.op(OP_LOAD, &[t_vec2, v_uv, in_uv]);
    b.op(OP_COMPOSITE_EXTRACT, &[t_f32, v_u, v_uv, 0]);
    b.op(OP_COMPOSITE_EXTRACT, &[t_f32, v_v, v_uv, 1]);
    b.op(OP_F_ORD_LESS_THAN, &[t_bool, v_discard, v_v, c_thresh]);
    b.op(OP_SELECTION_MERGE, &[lbl_keep, 0]);
    b.op(OP_BRANCH_CONDITIONAL, &[v_discard, lbl_kill, lbl_keep]);

    b.op(OP_LABEL, &[lbl_kill]);
    b.op(OP_KILL, &[]);

    b.op(OP_LABEL, &[lbl_keep]);
    b.op(OP_COMPOSITE_CONSTRUCT, &[t_vec4, v_splat, v_u, v_u, v_u, v_u]);
    b.op(OP_EXT_INST, &[t_vec4, v_col, glsl, GLSL_FMIX, c_col_a, c_col_b, v_splat]);
    b.op(OP_STORE, &[out_color, v_col]);
    b.op(OP_RETURN, &[]);
    b.op(OP_FUNCTION_END, &[]);
    b.finish()
}

/// CPU reference evaluator for `build_spirv_vkcube_vs()` (column-major `mvp * vec4(pos, 1.0)`).
/// Real-world 3D `vkcube` colored Vertex Shader (SPIR-V 1.3):
/// - `layout(location = 0) in vec3 in_pos;`
/// - `layout(location = 1) in vec3 in_color;`
/// - `layout(push_constant) uniform PC { mat4 mvp; } pc;`
/// - `layout(location = 0) out vec4 out_color;`
/// - `gl_Position = pc.mvp * vec4(in_pos, 1.0);`
/// - `out_color = vec4(in_color, 1.0);`
pub fn build_spirv_vkcube_color_vs() -> Vec<u32> {
    let mut b = SpvBuilder::new();
    let main_fn = b.alloc_id();
    let in_pos = b.alloc_id();
    let in_color = b.alloc_id();
    let pc_var = b.alloc_id();
    let out_pos = b.alloc_id();
    let out_color = b.alloc_id();

    let t_void = b.alloc_id();
    let t_f32 = b.alloc_id();
    let t_u32 = b.alloc_id();
    let t_vec3 = b.alloc_id();
    let t_vec4 = b.alloc_id();
    let t_mat4 = b.alloc_id();
    let t_pc_struct = b.alloc_id();
    let t_fn = b.alloc_id();
    let t_ptr_in_v3 = b.alloc_id();
    let t_ptr_out_v4 = b.alloc_id();
    let t_ptr_pc_struct = b.alloc_id();
    let t_ptr_pc_mat4 = b.alloc_id();

    let c_u0 = b.alloc_id();
    let c_f1 = b.alloc_id();

    b.op(OP_CAPABILITY, &[CAP_SHADER]);
    b.op(OP_MEMORY_MODEL, &[ADDR_MODEL_LOGICAL, MEM_MODEL_GLSL450]);
    b.entry_point(
        EXEC_MODEL_VERTEX,
        main_fn,
        "main",
        &[in_pos, in_color, out_pos, out_color],
    );

    b.op(OP_DECORATE, &[in_pos, DEC_LOCATION, 0]);
    b.op(OP_DECORATE, &[in_color, DEC_LOCATION, 1]);
    b.op(OP_DECORATE, &[out_pos, DEC_BUILTIN, BUILTIN_POSITION]);
    b.op(OP_DECORATE, &[out_color, DEC_LOCATION, 0]);
    b.op(OP_DECORATE, &[t_pc_struct, DEC_BLOCK]);
    b.op(OP_MEMBER_DECORATE, &[t_pc_struct, 0, DEC_COL_MAJOR]);
    b.op(OP_MEMBER_DECORATE, &[t_pc_struct, 0, DEC_OFFSET, 0]);
    b.op(OP_MEMBER_DECORATE, &[t_pc_struct, 0, DEC_MATRIX_STRIDE, 16]);

    b.op(OP_TYPE_VOID, &[t_void]);
    b.op(OP_TYPE_FLOAT, &[t_f32, 32]);
    b.op(OP_TYPE_INT, &[t_u32, 32, 0]);
    b.op(OP_TYPE_VECTOR, &[t_vec3, t_f32, 3]);
    b.op(OP_TYPE_VECTOR, &[t_vec4, t_f32, 4]);
    b.op(OP_TYPE_MATRIX, &[t_mat4, t_vec4, 4]);
    b.op(OP_TYPE_STRUCT, &[t_pc_struct, t_mat4]);
    b.op(OP_TYPE_FUNCTION, &[t_fn, t_void]);
    b.op(OP_TYPE_POINTER, &[t_ptr_in_v3, SC_INPUT, t_vec3]);
    b.op(OP_TYPE_POINTER, &[t_ptr_out_v4, SC_OUTPUT, t_vec4]);
    b.op(OP_TYPE_POINTER, &[t_ptr_pc_struct, SC_PUSH_CONSTANT, t_pc_struct]);
    b.op(OP_TYPE_POINTER, &[t_ptr_pc_mat4, SC_PUSH_CONSTANT, t_mat4]);

    b.op(OP_CONSTANT, &[t_u32, c_u0, 0]);
    b.op(OP_CONSTANT, &[t_f32, c_f1, 1.0f32.to_bits()]);

    b.op(OP_VARIABLE, &[t_ptr_in_v3, in_pos, SC_INPUT]);
    b.op(OP_VARIABLE, &[t_ptr_in_v3, in_color, SC_INPUT]);
    b.op(OP_VARIABLE, &[t_ptr_pc_struct, pc_var, SC_PUSH_CONSTANT]);
    b.op(OP_VARIABLE, &[t_ptr_out_v4, out_pos, SC_OUTPUT]);
    b.op(OP_VARIABLE, &[t_ptr_out_v4, out_color, SC_OUTPUT]);

    let entry_lbl = b.alloc_id();
    let v_pos = b.alloc_id();
    let v_col = b.alloc_id();
    let p_mvp = b.alloc_id();
    let v_mvp = b.alloc_id();
    let px = b.alloc_id();
    let py = b.alloc_id();
    let pz = b.alloc_id();
    let pos4 = b.alloc_id();
    let clip_pos = b.alloc_id();
    let cx = b.alloc_id();
    let cy = b.alloc_id();
    let cz = b.alloc_id();
    let col4 = b.alloc_id();

    b.op(OP_FUNCTION, &[t_void, main_fn, 0, t_fn]);
    b.op(OP_LABEL, &[entry_lbl]);
    b.op(OP_LOAD, &[t_vec3, v_pos, in_pos]);
    b.op(OP_LOAD, &[t_vec3, v_col, in_color]);
    b.op(OP_ACCESS_CHAIN, &[t_ptr_pc_mat4, p_mvp, pc_var, c_u0]);
    b.op(OP_LOAD, &[t_mat4, v_mvp, p_mvp]);
    b.op(OP_COMPOSITE_EXTRACT, &[t_f32, px, v_pos, 0]);
    b.op(OP_COMPOSITE_EXTRACT, &[t_f32, py, v_pos, 1]);
    b.op(OP_COMPOSITE_EXTRACT, &[t_f32, pz, v_pos, 2]);
    b.op(OP_COMPOSITE_CONSTRUCT, &[t_vec4, pos4, px, py, pz, c_f1]);
    b.op(OP_MATRIX_TIMES_VECTOR, &[t_vec4, clip_pos, v_mvp, pos4]);
    b.op(OP_STORE, &[out_pos, clip_pos]);
    b.op(OP_COMPOSITE_EXTRACT, &[t_f32, cx, v_col, 0]);
    b.op(OP_COMPOSITE_EXTRACT, &[t_f32, cy, v_col, 1]);
    b.op(OP_COMPOSITE_EXTRACT, &[t_f32, cz, v_col, 2]);
    b.op(OP_COMPOSITE_CONSTRUCT, &[t_vec4, col4, cx, cy, cz, c_f1]);
    b.op(OP_STORE, &[out_color, col4]);
    b.op(OP_RETURN, &[]);
    b.op(OP_FUNCTION_END, &[]);
    b.finish()
}

pub fn eval_vkcube_vs_cpu(mvp: &[[f32; 4]; 4], pos: [f32; 3]) -> [f32; 4] {
    let v = [pos[0], pos[1], pos[2], 1.0];
    let mut out = [0.0f32; 4];
    for r in 0..4 {
        out[r] = mvp[0][r] * v[0] + mvp[1][r] * v[1] + mvp[2][r] * v[2] + mvp[3][r] * v[3];
    }
    out
}

/// CPU reference evaluator for `build_spirv_control_flow_cs()`.
pub fn eval_control_flow_cs_cpu(idx: u32) -> f32 {
    let mut acc = 0.0f32;
    for i in 0..4u32 {
        acc += (idx as f32) + (i as f32);
    }
    let sel = if (idx & 1) == 0 {
        acc.max(0.0).sqrt()
    } else {
        acc * 0.5
    };
    sel.clamp(0.0, 100.0)
}

/// Vertex Shader for UE/Unity readiness tests:
/// - `in vec3 pos` at location 0 -> `gl_Position = vec4(pos, 1.0)`
/// - `in vec2 uv`  at location 1 -> `out vec2 v_uv` at location 0
pub fn build_spirv_quad_uv_vs() -> Vec<u32> {
    let mut b = SpvBuilder::new();
    let main_fn = b.alloc_id();
    let t_void = b.alloc_id();
    let t_fn = b.alloc_id();
    let t_f32 = b.alloc_id();
    let t_vec2 = b.alloc_id();
    let t_vec3 = b.alloc_id();
    let t_vec4 = b.alloc_id();
    let t_ptr_in_v3 = b.alloc_id();
    let t_ptr_in_v2 = b.alloc_id();
    let t_ptr_out_v4 = b.alloc_id();
    let t_ptr_out_v2 = b.alloc_id();

    let c_f1 = b.alloc_id();
    let in_pos = b.alloc_id();
    let in_uv = b.alloc_id();
    let out_pos = b.alloc_id();
    let out_uv = b.alloc_id();

    b.op(OP_CAPABILITY, &[CAP_SHADER]);
    b.op(OP_MEMORY_MODEL, &[ADDR_MODEL_LOGICAL, MEM_MODEL_GLSL450]);
    b.entry_point(EXEC_MODEL_VERTEX, main_fn, "main", &[in_pos, in_uv, out_pos, out_uv]);

    b.op(OP_DECORATE, &[in_pos, DEC_LOCATION, 0]);
    b.op(OP_DECORATE, &[in_uv, DEC_LOCATION, 1]);
    b.op(OP_DECORATE, &[out_pos, DEC_BUILTIN, BUILTIN_POSITION]);
    b.op(OP_DECORATE, &[out_uv, DEC_LOCATION, 0]);

    b.op(OP_TYPE_VOID, &[t_void]);
    b.op(OP_TYPE_FLOAT, &[t_f32, 32]);
    b.op(OP_TYPE_VECTOR, &[t_vec2, t_f32, 2]);
    b.op(OP_TYPE_VECTOR, &[t_vec3, t_f32, 3]);
    b.op(OP_TYPE_VECTOR, &[t_vec4, t_f32, 4]);
    b.op(OP_TYPE_FUNCTION, &[t_fn, t_void]);
    b.op(OP_TYPE_POINTER, &[t_ptr_in_v3, SC_INPUT, t_vec3]);
    b.op(OP_TYPE_POINTER, &[t_ptr_in_v2, SC_INPUT, t_vec2]);
    b.op(OP_TYPE_POINTER, &[t_ptr_out_v4, SC_OUTPUT, t_vec4]);
    b.op(OP_TYPE_POINTER, &[t_ptr_out_v2, SC_OUTPUT, t_vec2]);

    b.op(OP_CONSTANT, &[t_f32, c_f1, 1.0f32.to_bits()]);

    b.op(OP_VARIABLE, &[t_ptr_in_v3, in_pos, SC_INPUT]);
    b.op(OP_VARIABLE, &[t_ptr_in_v2, in_uv, SC_INPUT]);
    b.op(OP_VARIABLE, &[t_ptr_out_v4, out_pos, SC_OUTPUT]);
    b.op(OP_VARIABLE, &[t_ptr_out_v2, out_uv, SC_OUTPUT]);

    let entry_lbl = b.alloc_id();
    let v_pos = b.alloc_id();
    let v_uv = b.alloc_id();
    let px = b.alloc_id();
    let py = b.alloc_id();
    let pz = b.alloc_id();
    let pos4 = b.alloc_id();

    b.op(OP_FUNCTION, &[t_void, main_fn, 0, t_fn]);
    b.op(OP_LABEL, &[entry_lbl]);
    b.op(OP_LOAD, &[t_vec3, v_pos, in_pos]);
    b.op(OP_LOAD, &[t_vec2, v_uv, in_uv]);
    b.op(OP_COMPOSITE_EXTRACT, &[t_f32, px, v_pos, 0]);
    b.op(OP_COMPOSITE_EXTRACT, &[t_f32, py, v_pos, 1]);
    b.op(OP_COMPOSITE_EXTRACT, &[t_f32, pz, v_pos, 2]);
    b.op(OP_COMPOSITE_CONSTRUCT, &[t_vec4, pos4, px, py, pz, c_f1]);
    b.op(OP_STORE, &[out_pos, pos4]);
    b.op(OP_STORE, &[out_uv, v_uv]);
    b.op(OP_RETURN, &[]);
    b.op(OP_FUNCTION_END, &[]);
    b.finish()
}

/// Fragment Shader reading `vec4 color` from Graphics UBO `set=0, binding=0`
/// (used for Depth Testing and Alpha Blending hardware tests).
pub fn build_spirv_ubo_color_fs() -> Vec<u32> {
    let mut b = SpvBuilder::new();
    let main_fn = b.alloc_id();
    let t_void = b.alloc_id();
    let t_fn = b.alloc_id();
    let t_u32 = b.alloc_id();
    let t_f32 = b.alloc_id();
    let t_vec4 = b.alloc_id();
    let t_ubo_struct = b.alloc_id();
    let t_ptr_ubo_struct = b.alloc_id();
    let t_ptr_ubo_v4 = b.alloc_id();
    let t_ptr_out_v4 = b.alloc_id();

    let c_u0 = b.alloc_id();
    let ubo_var = b.alloc_id();
    let out_color = b.alloc_id();

    b.op(OP_CAPABILITY, &[CAP_SHADER]);
    b.op(OP_MEMORY_MODEL, &[ADDR_MODEL_LOGICAL, MEM_MODEL_GLSL450]);
    b.entry_point(EXEC_MODEL_FRAGMENT, main_fn, "main", &[out_color]);
    b.op(OP_EXECUTION_MODE, &[main_fn, EXEC_MODE_ORIGIN_UPPER_LEFT]);

    b.op(OP_DECORATE, &[t_ubo_struct, DEC_BLOCK]);
    b.op(OP_MEMBER_DECORATE, &[t_ubo_struct, 0, DEC_OFFSET, 0]);
    b.op(OP_DECORATE, &[ubo_var, DEC_DESCRIPTOR_SET, 0]);
    b.op(OP_DECORATE, &[ubo_var, DEC_BINDING, 0]);
    b.op(OP_DECORATE, &[out_color, DEC_LOCATION, 0]);

    b.op(OP_TYPE_VOID, &[t_void]);
    b.op(OP_TYPE_INT, &[t_u32, 32, 0]);
    b.op(OP_TYPE_FLOAT, &[t_f32, 32]);
    b.op(OP_TYPE_VECTOR, &[t_vec4, t_f32, 4]);
    b.op(OP_TYPE_STRUCT, &[t_ubo_struct, t_vec4]);
    b.op(OP_TYPE_FUNCTION, &[t_fn, t_void]);
    b.op(OP_TYPE_POINTER, &[t_ptr_ubo_struct, SC_UNIFORM, t_ubo_struct]);
    b.op(OP_TYPE_POINTER, &[t_ptr_ubo_v4, SC_UNIFORM, t_vec4]);
    b.op(OP_TYPE_POINTER, &[t_ptr_out_v4, SC_OUTPUT, t_vec4]);

    b.op(OP_CONSTANT, &[t_u32, c_u0, 0]);
    b.op(OP_VARIABLE, &[t_ptr_ubo_struct, ubo_var, SC_UNIFORM]);
    b.op(OP_VARIABLE, &[t_ptr_out_v4, out_color, SC_OUTPUT]);

    let entry_lbl = b.alloc_id();
    let p_col = b.alloc_id();
    let v_col = b.alloc_id();

    b.op(OP_FUNCTION, &[t_void, main_fn, 0, t_fn]);
    b.op(OP_LABEL, &[entry_lbl]);
    b.op(OP_ACCESS_CHAIN, &[t_ptr_ubo_v4, p_col, ubo_var, c_u0]);
    b.op(OP_LOAD, &[t_vec4, v_col, p_col]);
    b.op(OP_STORE, &[out_color, v_col]);
    b.op(OP_RETURN, &[]);
    b.op(OP_FUNCTION_END, &[]);
    b.finish()
}

/// Fragment Shader sampling `sampler2D tex` (`set=0, binding=1`) at `in vec2 v_uv` (loc 0)
/// and multiplying by `vec4 tint` from UBO (`set=0, binding=0`).
pub fn build_spirv_ubo_tex_fs() -> Vec<u32> {
    let mut b = SpvBuilder::new();
    let main_fn = b.alloc_id();
    let t_void = b.alloc_id();
    let t_fn = b.alloc_id();
    let t_u32 = b.alloc_id();
    let t_f32 = b.alloc_id();
    let t_vec2 = b.alloc_id();
    let t_vec4 = b.alloc_id();
    let t_ubo_struct = b.alloc_id();
    let t_img_2d = b.alloc_id();
    let t_samp_img = b.alloc_id();
    let t_ptr_in_v2 = b.alloc_id();
    let t_ptr_ubo_struct = b.alloc_id();
    let t_ptr_ubo_v4 = b.alloc_id();
    let t_ptr_samp_img = b.alloc_id();
    let t_ptr_out_v4 = b.alloc_id();

    let c_u0 = b.alloc_id();
    let in_uv = b.alloc_id();
    let ubo_var = b.alloc_id();
    let tex_var = b.alloc_id();
    let out_color = b.alloc_id();

    b.op(OP_CAPABILITY, &[CAP_SHADER]);
    b.op(OP_MEMORY_MODEL, &[ADDR_MODEL_LOGICAL, MEM_MODEL_GLSL450]);
    b.entry_point(EXEC_MODEL_FRAGMENT, main_fn, "main", &[in_uv, out_color]);
    b.op(OP_EXECUTION_MODE, &[main_fn, EXEC_MODE_ORIGIN_UPPER_LEFT]);

    b.op(OP_DECORATE, &[in_uv, DEC_LOCATION, 0]);
    b.op(OP_DECORATE, &[t_ubo_struct, DEC_BLOCK]);
    b.op(OP_MEMBER_DECORATE, &[t_ubo_struct, 0, DEC_OFFSET, 0]);
    b.op(OP_DECORATE, &[ubo_var, DEC_DESCRIPTOR_SET, 0]);
    b.op(OP_DECORATE, &[ubo_var, DEC_BINDING, 0]);
    b.op(OP_DECORATE, &[tex_var, DEC_DESCRIPTOR_SET, 0]);
    b.op(OP_DECORATE, &[tex_var, DEC_BINDING, 1]);
    b.op(OP_DECORATE, &[out_color, DEC_LOCATION, 0]);

    b.op(OP_TYPE_VOID, &[t_void]);
    b.op(OP_TYPE_INT, &[t_u32, 32, 0]);
    b.op(OP_TYPE_FLOAT, &[t_f32, 32]);
    b.op(OP_TYPE_VECTOR, &[t_vec2, t_f32, 2]);
    b.op(OP_TYPE_VECTOR, &[t_vec4, t_f32, 4]);
    b.op(OP_TYPE_STRUCT, &[t_ubo_struct, t_vec4]);
    // OpTypeImage: result, sampled_type=f32, dim=1(2D), depth=0, arrayed=0, ms=0, sampled=1, fmt=0
    b.op(OP_TYPE_IMAGE, &[t_img_2d, t_f32, 1, 0, 0, 0, 1, 0]);
    b.op(OP_TYPE_SAMPLED_IMAGE, &[t_samp_img, t_img_2d]);
    b.op(OP_TYPE_FUNCTION, &[t_fn, t_void]);
    b.op(OP_TYPE_POINTER, &[t_ptr_in_v2, SC_INPUT, t_vec2]);
    b.op(OP_TYPE_POINTER, &[t_ptr_ubo_struct, SC_UNIFORM, t_ubo_struct]);
    b.op(OP_TYPE_POINTER, &[t_ptr_ubo_v4, SC_UNIFORM, t_vec4]);
    b.op(OP_TYPE_POINTER, &[t_ptr_samp_img, SC_UNIFORM_CONSTANT, t_samp_img]);
    b.op(OP_TYPE_POINTER, &[t_ptr_out_v4, SC_OUTPUT, t_vec4]);

    b.op(OP_CONSTANT, &[t_u32, c_u0, 0]);
    b.op(OP_VARIABLE, &[t_ptr_in_v2, in_uv, SC_INPUT]);
    b.op(OP_VARIABLE, &[t_ptr_ubo_struct, ubo_var, SC_UNIFORM]);
    b.op(OP_VARIABLE, &[t_ptr_samp_img, tex_var, SC_UNIFORM_CONSTANT]);
    b.op(OP_VARIABLE, &[t_ptr_out_v4, out_color, SC_OUTPUT]);

    let entry_lbl = b.alloc_id();
    let v_uv = b.alloc_id();
    let p_tint = b.alloc_id();
    let v_tint = b.alloc_id();
    let v_samp = b.alloc_id();
    let v_texel = b.alloc_id();
    let v_final = b.alloc_id();

    b.op(OP_FUNCTION, &[t_void, main_fn, 0, t_fn]);
    b.op(OP_LABEL, &[entry_lbl]);
    b.op(OP_LOAD, &[t_vec2, v_uv, in_uv]);
    b.op(OP_ACCESS_CHAIN, &[t_ptr_ubo_v4, p_tint, ubo_var, c_u0]);
    b.op(OP_LOAD, &[t_vec4, v_tint, p_tint]);
    b.op(OP_LOAD, &[t_samp_img, v_samp, tex_var]);
    b.op(OP_IMAGE_SAMPLE_IMPLICIT_LOD, &[t_vec4, v_texel, v_samp, v_uv]);
    b.op(OP_FMUL, &[t_vec4, v_final, v_texel, v_tint]);
    b.op(OP_STORE, &[out_color, v_final]);
    b.op(OP_RETURN, &[]);
    b.op(OP_FUNCTION_END, &[]);
    b.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn verify_spirv_framing(words: &[u32]) {
        assert!(words.len() >= 5);
        assert_eq!(words[0], SPIRV_MAGIC);
        let mut i = 5usize;
        while i < words.len() {
            let wc = (words[i] >> 16) as usize;
            assert!(wc >= 1 && i + wc <= words.len());
            i += wc;
        }
        assert_eq!(i, words.len());
    }

    #[test]
    fn test_all_four_gaming_shaders_framing_and_cpu_refs() {
        verify_spirv_framing(&build_spirv_vkcube_vs());
        verify_spirv_framing(&build_spirv_vkcube_fs());
        verify_spirv_framing(&build_spirv_control_flow_cs(64));
        verify_spirv_framing(&build_spirv_discard_depth_fs());

        let id_mat = [
            [1.0, 0.0, 0.0, 0.0],
            [0.0, 1.0, 0.0, 0.0],
            [0.0, 0.0, 1.0, 0.0],
            [10.0, 20.0, 30.0, 1.0],
        ];
        assert_eq!(eval_vkcube_vs_cpu(&id_mat, [1.0, 2.0, 3.0]), [11.0, 22.0, 33.0, 1.0]);
        assert!((eval_control_flow_cs_cpu(0) - 6.0f32.sqrt()).abs() < 1e-6);
        assert!((eval_control_flow_cs_cpu(1) - 5.0).abs() < 1e-6);
    }
}
