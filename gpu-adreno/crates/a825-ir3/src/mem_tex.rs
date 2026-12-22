//! Adreno Gen8 (`a825` / `gen8_6_0`) `cat5` texture/derivative and `cat6`/`cat7`
//! memory/UBO/SSBO/image/atomic/barrier ISA encoders.
//!
//! Bit encodings verified against `whitebelyash/mesa-unified` (`turnip/gen8`):
//! `src/freedreno/isa/ir3-{common,cat5,cat6,cat7}.xml` and `encode.c`.

#![allow(dead_code)]

/// `cat5` result type (`#type`, `bits 46:44`, `ir3-common.xml`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u64)]
pub enum TexType {
    F16 = 0,
    F32 = 1,
    U16 = 2,
    U32 = 3,
    S16 = 4,
    S32 = 5,
}

/// Texture dimensionality flags (`ir3-cat5.xml` bits `48` = `.3d`, `49` = `.a`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TexDim {
    D1,
    D2,
    D3,
    Cube,
    D2Array,
}

/// `cat5` opcodes (`bits 58:54`, `ir3-cat5.xml`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u64)]
pub enum Cat5Op {
    Isam = 0b00000,
    Isaml = 0b00001,
    Isamm = 0b00010,
    Sam = 0b00011,
    Samb = 0b00100,
    Saml = 0b00101,
    Samgq = 0b00110,
    Getlod = 0b00111,
    Conv = 0b01000,
    Convm = 0b01001,
    Getsize = 0b01010,
    Getbuf = 0b01011,
    Getpos = 0b01100,
    Getinfo = 0b01101,
    Dsx = 0b01110,
    Dsy = 0b01111,
    Gather4R = 0b10000,
    Gather4G = 0b10001,
    Gather4B = 0b10010,
    Gather4A = 0b10011,
    Dsxpp1 = 0b11000,
    Dsypp1 = 0b11001,
    Rgetpos = 0b11010,
    Rgetinfo = 0b11011,
}

/// `cat5` bindless / `s2en` descriptor mode (`bits 31:29`, `ir3-cat5.xml`).
pub const CAT5_DESC_BINDLESS_IMM: u64 = 6;

/// Descriptor and flag bundle for A7xx/A8xx `cat5` bindless texture operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cat5Desc {
    pub base: u8,
    pub tex_idx: u8,
    pub samp_idx: u8,
    pub wrmask: u8,
    pub dim: TexDim,
    pub ty: TexType,
    pub shadow: bool,
    pub offset: bool,
    pub proj: bool,
    pub s2en: bool,
    pub full_src1: bool,
}

impl Cat5Desc {
    #[inline]
    pub const fn encode_cat5(
        self,
        op: Cat5Op,
        dst_reg: u8,
        src1_reg: u8,
        src2_reg: u8,
        src3_gpr: u8,
    ) -> u64 {
        let cat: u64 = 5 << 61;
        let opc: u64 = (op as u64) << 54;
        let proj: u64 = (self.proj as u64) << 53;
        let off: u64 = (self.offset as u64) << 52;
        let s2en_bindless: u64 = 1 << 51;
        let sv: u64 = (self.shadow as u64) << 50;
        let (is_3d, is_a) = match self.dim {
            TexDim::D3 | TexDim::Cube => (1u64, 0u64),
            TexDim::D2Array => (0u64, 1u64),
            TexDim::D1 | TexDim::D2 => (0u64, 0u64),
        };
        let base_lo: u64 = ((self.base & 0x1) as u64) << 47;
        let base_hi: u64 = (((self.base >> 1) & 0x3) as u64) << 19;
        let ty: u64 = (self.ty as u64) << 44;
        let wrmask: u64 = ((self.wrmask & 0xf) as u64) << 40;
        let dst: u64 = (dst_reg as u64) << 32;
        let (desc_mode, src3) = if self.s2en {
            (5u64 << 29, (src3_gpr as u64) << 21)
        } else {
            let imm = (((self.tex_idx & 0xf) as u64) << 4) | ((self.samp_idx & 0xf) as u64);
            (CAT5_DESC_BINDLESS_IMM << 29, imm << 21)
        };
        let src2: u64 = (src2_reg as u64) << 9;
        let src1: u64 = (src1_reg as u64) << 1;
        let full: u64 = self.full_src1 as u64;
        cat | opc
            | proj
            | off
            | s2en_bindless
            | sv
            | (is_a << 49)
            | (is_3d << 48)
            | base_lo
            | ty
            | wrmask
            | dst
            | desc_mode
            | src3
            | base_hi
            | src2
            | src1
            | full
    }
}

/// Bindless `isaml` (`texelFetch` with integer coords + integer LOD, `cat5`, `opc = 0b00001`).
#[inline]
pub const fn isaml_bindless(dst: u8, coord_reg: u8, lod_reg: u8, desc: Cat5Desc) -> u64 {
    let mut d = desc;
    d.samp_idx = 0;
    d.encode_cat5(Cat5Op::Isaml, dst, coord_reg, lod_reg, 0)
}

/// Bindless `gather4{r,g,b,a}` (`cat5`, `opc = 0b10000..0b10011`).
#[inline]
pub const fn gather4_bindless(comp: u32, dst: u8, coord_reg: u8, desc: Cat5Desc) -> u64 {
    let op = match comp & 3 {
        0 => Cat5Op::Gather4R,
        1 => Cat5Op::Gather4G,
        2 => Cat5Op::Gather4B,
        _ => Cat5Op::Gather4A,
    };
    desc.encode_cat5(op, dst, coord_reg, 0, 0)
}

/// Bindless `sam` (`cat5`, `opc = 0b00011`).
#[inline]
pub const fn sam_bindless(dst: u8, coord_reg: u8, desc: Cat5Desc) -> u64 {
    desc.encode_cat5(Cat5Op::Sam, dst, coord_reg, 0, 0)
}

/// Bindless `saml` with explicit LOD in `lod_reg` (`cat5`, `opc = 0b00101`).
#[inline]
pub const fn saml_bindless(dst: u8, coord_reg: u8, lod_reg: u8, desc: Cat5Desc) -> u64 {
    desc.encode_cat5(Cat5Op::Saml, dst, coord_reg, lod_reg, 0)
}

/// Bindless `samb` with LOD bias in `bias_reg` (`cat5`, `opc = 0b00100`).
#[inline]
pub const fn samb_bindless(dst: u8, coord_reg: u8, bias_reg: u8, desc: Cat5Desc) -> u64 {
    desc.encode_cat5(Cat5Op::Samb, dst, coord_reg, bias_reg, 0)
}

/// Bindless `getsize` (`cat5`, `opc = 0b01010`).
#[inline]
pub const fn getsize_bindless(dst: u8, lod_reg: u8, desc: Cat5Desc) -> u64 {
    let mut d = desc;
    d.samp_idx = 0;
    d.encode_cat5(Cat5Op::Getsize, dst, lod_reg, 0, 0)
}

/// `dsx.f32 r<dst>, r<src>` (`cat5`, `opc = 0b01110`).
#[inline]
pub const fn dsx_f32(dst: u8, src: u8) -> u64 {
    (5u64 << 61)
        | ((Cat5Op::Dsx as u64) << 54)
        | ((TexType::F32 as u64) << 44)
        | (0b0001u64 << 40)
        | ((dst as u64) << 32)
        | ((src as u64) << 1)
        | 1
}

/// `dsy.f32 r<dst>, r<src>` (`cat5`, `opc = 0b01111`).
#[inline]
pub const fn dsy_f32(dst: u8, src: u8) -> u64 {
    (5u64 << 61)
        | ((Cat5Op::Dsy as u64) << 54)
        | ((TexType::F32 as u64) << 44)
        | (0b0001u64 << 40)
        | ((dst as u64) << 32)
        | ((src as u64) << 1)
        | 1
}

/// `dsxpp.1 r<dst>, r<src>` (`cat5`, `opc = 0b11000`).
#[inline]
pub const fn dsxpp_f32(dst: u8, src: u8) -> u64 {
    (5u64 << 61)
        | ((Cat5Op::Dsxpp1 as u64) << 54)
        | (0b0001u64 << 40)
        | ((dst as u64) << 32)
        | ((src as u64) << 1)
        | 1
}

/// `dsypp.1 r<dst>, r<src>` (`cat5`, `opc = 0b11001`).
#[inline]
pub const fn dsypp_f32(dst: u8, src: u8) -> u64 {
    (5u64 << 61)
        | ((Cat5Op::Dsypp1 as u64) << 54)
        | (0b0001u64 << 40)
        | ((dst as u64) << 32)
        | ((src as u64) << 1)
        | 1
}

/// `cat6` memory element type (`#type`, `bits 51:49`, `ir3-common.xml`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u64)]
pub enum Cat6Type {
    F16 = 0,
    F32 = 1,
    U16 = 2,
    U32 = 3,
    S16 = 4,
    S32 = 5,
    U8 = 6,
    S8 = 7,
}

/// `cat6` atomic opcodes (`bits 58:54` for global/local, `ir3-cat6.xml`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u64)]
pub enum AtomicOp {
    Add = 0b10000,
    Sub = 0b10001,
    Xchg = 0b10010,
    Inc = 0b10011,
    Dec = 0b10100,
    Cmpxchg = 0b10101,
    Min = 0b10110,
    Max = 0b10111,
    And = 0b11000,
    Or = 0b11001,
    Xor = 0b11010,
}

/// A8xx `ldc` bindless UBO/SSBO constant load (`cat6`, `SP` bit 21 = 1).
#[inline]
pub const fn ldc_bindless(dst: u8, base: u8, desc_idx: u8, dword_offset: u8, dwords: u8) -> u64 {
    let cat: u64 = 6 << 61;
    let mode_ldc: u64 = 0b10 << 52;
    let ty_u32: u64 = 3 << 49;
    let ubo: u64 = (desc_idx as u64) << 41;
    let dst_f: u64 = (dst as u64) << 32;
    let src1: u64 = (dword_offset as u64) << 24;
    let src1_im: u64 = 1 << 23;
    let bit22: u64 = 1 << 22;
    let sp_a8xx: u64 = 1 << 21; // Mandatory on A8xx (ISA_GPU_ID >= 800).
    let opc: u64 = 0b011110 << 14;
    let sz_m1: u64 = (((dwords.saturating_sub(1)) & 0x3) as u64) << 12;
    let bindless: u64 = 1 << 8;
    let base_f: u64 = ((base & 0x7) as u64) << 1;
    cat | mode_ldc | ty_u32 | ubo | dst_f | src1 | src1_im | bit22 | sp_a8xx | opc | sz_m1 | bindless | base_f
}

/// A8xx `ldc.k` preamble constant hoist (`cat6`, `SP` bit 21 = 1).
/// Caller must load component offset (`dst_const_vec4 * 4`) into `a1.x` before `ldc.k`.
#[inline]
pub const fn ldc_k_preamble(
    _dst_const_vec4: u8,
    base: u8,
    desc_idx: u8,
    offset_vec4: u8,
    vec4_count: u8,
) -> u64 {
    let cat: u64 = 6 << 61;
    let mode_ldc_k: u64 = 0b11 << 52;
    let ty_u32: u64 = 3 << 49;
    let ubo: u64 = (desc_idx as u64) << 41;
    let load_size_m1: u64 = (vec4_count.saturating_sub(1) as u64) << 32;
    let src1: u64 = (offset_vec4 as u64) << 24;
    let src1_im: u64 = 1 << 23;
    let bit22: u64 = 1 << 22;
    let sp_a8xx: u64 = 1 << 21; // Mandatory on A8xx (ISA_GPU_ID >= 800).
    let opc: u64 = 0b011110 << 14;
    let bindless: u64 = 1 << 8;
    let base_f: u64 = ((base & 0x7) as u64) << 1;
    cat | mode_ldc_k | ty_u32 | ubo | load_size_m1 | src1 | src1_im | bit22 | sp_a8xx | opc | bindless | base_f
}

/// Typed `ldg` global load (`cat6`, `opc = 0b00000`).
#[inline]
pub const fn ldg_typed(dst: u8, addr_lo_reg: u8, byte_off: i16, ty: Cat6Type, components: u8) -> u64 {
    let cat: u64 = 6 << 61;
    let ty_f: u64 = (ty as u64) << 49;
    let dst_f: u64 = (dst as u64) << 32;
    let size: u64 = ((components as u64) & 0x7) << 24;
    let bit23: u64 = 1 << 23;
    let src1: u64 = (addr_lo_reg as u64) << 14;
    let off: u64 = (((byte_off as u16) & 0x1fff) as u64) << 1;
    cat | ty_f | dst_f | size | bit23 | src1 | off | 1
}

/// Typed `stg` global store (`cat6`, `opc = 0b00011`).
#[inline]
pub const fn stg_typed(addr_lo_reg: u8, byte_off: i16, src_reg: u8, ty: Cat6Type, components: u8) -> u64 {
    let cat: u64 = 6 << 61;
    let opc: u64 = 0b00011 << 54;
    let ty_f: u64 = (ty as u64) << 49;
    let src1: u64 = (addr_lo_reg as u64) << 41;
    let dst_off: u64 = 1 << 40;
    let off_u = (byte_off as u16) & 0x1fff;
    let off_lo: u64 = ((off_u & 0xff) as u64) << 32;
    let size: u64 = ((components as u64) & 0x7) << 24;
    let bit23: u64 = 1 << 23;
    let off_hi: u64 = (((off_u >> 8) & 0x1f) as u64) << 9;
    let src3: u64 = (src_reg as u64) << 1;
    cat | opc | ty_f | src1 | dst_off | off_lo | size | bit23 | off_hi | src3
}

/// `ldl` workgroup shared-memory load (`cat6`, `opc = 0b00001`).
#[inline]
pub const fn ldl(dst: u8, offset_reg: u8, imm_off: i16, ty: Cat6Type, components: u8) -> u64 {
    (6u64 << 61)
        | (0b00001u64 << 54)
        | ((ty as u64) << 49)
        | ((dst as u64) << 32)
        | ((components as u64) << 24)
        | (1u64 << 23)
        | ((offset_reg as u64) << 14)
        | ((((imm_off as u16) & 0x1fff) as u64) << 1)
        | 1
}

/// `stl` workgroup shared-memory store (`cat6`, `opc = 0b00100`).
#[inline]
pub const fn stl(offset_reg: u8, imm_off: i16, src_reg: u8, ty: Cat6Type, components: u8) -> u64 {
    let off_u = (imm_off as u16) & 0x1fff;
    (6u64 << 61)
        | (0b00100u64 << 54)
        | ((ty as u64) << 49)
        | ((offset_reg as u64) << 41)
        | (1u64 << 40)
        | (((off_u & 0xff) as u64) << 32)
        | ((components as u64) << 24)
        | (1u64 << 23)
        | ((((off_u >> 8) & 0x1f) as u64) << 9)
        | ((src_reg as u64) << 1)
}

/// `ldp` private scratch-memory load (`cat6`, `opc = 0b00010`).
#[inline]
pub const fn ldp(dst: u8, offset_reg: u8, imm_off: i16, ty: Cat6Type, components: u8) -> u64 {
    (6u64 << 61)
        | (0b00010u64 << 54)
        | ((ty as u64) << 49)
        | ((dst as u64) << 32)
        | ((components as u64) << 24)
        | (1u64 << 23)
        | ((offset_reg as u64) << 14)
        | ((((imm_off as u16) & 0x1fff) as u64) << 1)
        | 1
}

/// `stp` private scratch-memory store (`cat6`, `opc = 0b00101`).
#[inline]
pub const fn stp(offset_reg: u8, imm_off: i16, src_reg: u8, ty: Cat6Type, components: u8) -> u64 {
    let off_u = (imm_off as u16) & 0x1fff;
    (6u64 << 61)
        | (0b00101u64 << 54)
        | ((ty as u64) << 49)
        | ((offset_reg as u64) << 41)
        | (1u64 << 40)
        | (((off_u & 0xff) as u64) << 32)
        | ((components as u64) << 24)
        | (1u64 << 23)
        | ((((off_u >> 8) & 0x1f) as u64) << 9)
        | ((src_reg as u64) << 1)
}

/// `ldlv` flat varying load in FS (`cat6`, `opc = 0b11111`, `23:22 = 0b11`, `bit 0 = 0`).
#[inline]
pub const fn ldlv(dst: u8, bary_offset: u16, components: u8) -> u64 {
    (6u64 << 61)
        | (0b11111u64 << 54)
        | ((Cat6Type::U32 as u64) << 49)
        | ((dst as u64) << 32)
        | ((components as u64) << 24)
        | (0b11u64 << 22)
        | (((bary_offset & 0x1fff) as u64) << 1)
}

/// `ldib.b` bindless storage image load (`cat6`, `opc = 0b000110`).
#[inline]
pub const fn ldib_bindless(
    dst: u8,
    base: u8,
    uav_idx: u8,
    coord_reg: u8,
    ty: Cat6Type,
    dims: u8,
    components: u8,
    typed: bool,
) -> u64 {
    (6u64 << 61)
        | (0b10u64 << 52)
        | ((ty as u64) << 49)
        | ((uav_idx as u64) << 41)
        | ((dst as u64) << 32)
        | ((coord_reg as u64) << 24)
        | (0b110u64 << 20)
        | (0b000110u64 << 14)
        | (((components.saturating_sub(1) & 0x3) as u64) << 12)
        | ((typed as u64) << 11)
        | (((dims.saturating_sub(1) & 0x3) as u64) << 9)
        | (1u64 << 8)
        | (((base & 0x7) as u64) << 1)
}

/// `stib.b` bindless storage image store (`cat6`, `opc = 0b011101`).
#[inline]
pub const fn stib_bindless(
    base: u8,
    uav_idx: u8,
    coord_reg: u8,
    data_reg: u8,
    ty: Cat6Type,
    dims: u8,
    components: u8,
    typed: bool,
) -> u64 {
    (6u64 << 61)
        | (0b10u64 << 52)
        | ((ty as u64) << 49)
        | ((uav_idx as u64) << 41)
        | ((data_reg as u64) << 32)
        | ((coord_reg as u64) << 24)
        | (0b110u64 << 20)
        | (0b011101u64 << 14)
        | (((components.saturating_sub(1) & 0x3) as u64) << 12)
        | ((typed as u64) << 11)
        | (((dims.saturating_sub(1) & 0x3) as u64) << 9)
        | (1u64 << 8)
        | (((base & 0x7) as u64) << 1)
}

/// `atomic.g.<op>` global atomic (`cat6`, `bit52 = 1`, `bit0 = 1`).
#[inline]
pub const fn atomic_g(op: AtomicOp, dst: u8, addr_lo_reg: u8, data_reg: u8, ty: Cat6Type) -> u64 {
    (6u64 << 61)
        | ((op as u64) << 54)
        | (1u64 << 52)
        | ((ty as u64) << 49)
        | ((dst as u64) << 32)
        | ((data_reg as u64) << 24)
        | ((addr_lo_reg as u64) << 14)
        | 1
}

/// `atomic.<op>.l` workgroup local atomic (`cat6`, `bit52 = 0`, `bit0 = 1`).
#[inline]
pub const fn atomic_l(op: AtomicOp, dst: u8, off_reg: u8, data_reg: u8, ty: Cat6Type) -> u64 {
    (6u64 << 61)
        | ((op as u64) << 54)
        | ((ty as u64) << 49)
        | ((dst as u64) << 32)
        | ((data_reg as u64) << 24)
        | ((off_reg as u64) << 14)
        | 1
}

/// `fence.g.l.r.w` memory barrier (`cat7`, `opc = 0b0001`, `ir3-cat7.xml`).
#[inline]
pub const fn fence_g_l_r_w() -> u64 {
    (7u64 << 61)
        | (0b0001u64 << 55)
        | (1u64 << 54)
        | (1u64 << 53)
        | (1u64 << 52)
        | (1u64 << 51)
        | (1u64 << 49)
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEFAULT_DESC: Cat5Desc = Cat5Desc {
        base: 2,
        tex_idx: 3,
        samp_idx: 5,
        wrmask: 0b1111,
        dim: TexDim::D2,
        ty: TexType::F32,
        shadow: false,
        offset: false,
        proj: false,
        s2en: false,
        full_src1: true,
    };

    #[test]
    fn test_sam_bindless() {
        let s = sam_bindless(8, 4, DEFAULT_DESC);
        assert_eq!(s >> 61, 5);
        assert_eq!((s >> 54) & 0x1f, Cat5Op::Sam as u64);
        assert_eq!((s >> 51) & 1, 1);
        assert_eq!((s >> 47) & 1, 0);
        assert_eq!((s >> 19) & 3, 1);
        assert_eq!((s >> 29) & 7, CAT5_DESC_BINDLESS_IMM);
        assert_eq!((s >> 25) & 0xf, 3);
        assert_eq!((s >> 21) & 0xf, 5);
        assert_eq!((s >> 40) & 0xf, 0xf);
        assert_eq!((s >> 32) & 0xff, 8);
        assert_eq!((s >> 1) & 0xff, 4);
        assert_eq!(s & 1, 1);
    }

    #[test]
    fn test_ldc_and_ldc_k() {
        let l = ldc_bindless(4, 1, 7, 16, 4);
        assert_eq!(l >> 61, 6);
        assert_eq!((l >> 52) & 3, 0b10);
        assert_eq!((l >> 41) & 0xff, 7);
        assert_eq!((l >> 32) & 0xff, 4);
        assert_eq!((l >> 24) & 0xff, 16);
        assert_eq!((l >> 21) & 1, 1);
        assert_eq!((l >> 14) & 0x3f, 0b011110);
        assert_eq!((l >> 12) & 3, 3);
        assert_eq!((l >> 8) & 1, 1);
        assert_eq!((l >> 1) & 7, 1);

        let lk = ldc_k_preamble(0, 1, 7, 4, 8);
        assert_eq!(lk >> 61, 6);
        assert_eq!((lk >> 52) & 3, 0b11);
        assert_eq!((lk >> 32) & 0xff, 7);
        assert_eq!((lk >> 21) & 1, 1);
    }

    #[test]
    fn test_ldg_stg_ldl_stl_ldlv_atomic_fence() {
        let ld = ldg_typed(8, 0, 16, Cat6Type::F32, 4);
        assert_eq!(ld >> 61, 6);
        assert_eq!((ld >> 49) & 7, Cat6Type::F32 as u64);
        let st = stg_typed(0, 16, 8, Cat6Type::F32, 4);
        assert_eq!((st >> 54) & 0x1f, 0b00011);
        let sh_ld = ldl(4, 2, 8, Cat6Type::U32, 1);
        assert_eq!((sh_ld >> 54) & 0x1f, 0b00001);
        let sh_st = stl(2, 8, 4, Cat6Type::U32, 1);
        assert_eq!((sh_st >> 54) & 0x1f, 0b00100);
        let lv = ldlv(4, 8, 2);
        assert_eq!((lv >> 54) & 0x1f, 0b11111);
        let dx = dsx_f32(8, 4);
        assert_eq!((dx >> 54) & 0x1f, Cat5Op::Dsx as u64);
        let dy = dsy_f32(9, 4);
        assert_eq!((dy >> 54) & 0x1f, Cat5Op::Dsy as u64);
        let at = atomic_g(AtomicOp::Add, 10, 0, 2, Cat6Type::U32);
        assert_eq!((at >> 54) & 0x1f, AtomicOp::Add as u64);
        assert_eq!(fence_g_l_r_w(), 0xE0FA_0000_0000_0000);
    }
}
