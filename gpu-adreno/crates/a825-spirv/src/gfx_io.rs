//! Adreno 825 (gen8_6_0) graphics shader I/O, VFD vertex fetch layout,
//! VPC varying linkage, FS interpolation emitters, and descriptor/bindless reflection.
//!
//! Harmonized directly with `a825_ir3::bary_f` and `a825_ir3::mem_tex::ldlv`.

#![allow(dead_code)]

use a825_ir3::bary_f;
use a825_ir3::mem_tex::ldlv;
use std::collections::BTreeMap;

#[inline]
pub const fn regid(gpr: u32, comp: u32) -> u32 {
    (gpr << 2) | (comp & 0x3)
}

pub const REGID_UNUSED: u32 = regid(63, 0);

pub const VPC_VARYING_INTERP_MODE_0: u32 = 0x9240;
pub const VPC_VARYING_REPLACE_MODE_0: u32 = 0x9248;
pub const VPC_VARYING_LM_TRANSFER_CNTL_0: u32 = 0x9252;
pub const VPC_VS_CNTL: u32 = 0x9300;
pub const VPC_PS_CNTL: u32 = 0x9303;

pub const VFD_CNTL_0: u32 = 0xa000;
pub const VFD_CNTL_1: u32 = 0xa001;
pub const VFD_FETCH_INSTR_0: u32 = 0xa090;
pub const VFD_DEST_CNTL_0: u32 = 0xa0d0;

pub const SP_VS_OUTPUT_CNTL: u32 = 0xa802;
pub const SP_VS_OUTPUT_REG_0: u32 = 0xa803;
pub const SP_VS_VPC_DEST_REG_0: u32 = 0xa813;

pub const SP_PS_OUTPUT_CNTL: u32 = 0xa98c;
pub const SP_PS_OUTPUT_REG_0: u32 = 0xa98e;
pub const SP_PS_MRT_0: u32 = 0xa996;

pub const SP_GFX_BINDLESS_BASE_0: u32 = 0xab0a;
pub const SP_GFX_BINDLESS_MAX_BASES: u8 = 5;
pub const SP_SHARED_CONSTANT_GFX: u32 = 0xab30;
pub const SP_SHARED_CONSTANT_MAX_DWORDS: u32 = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VsInputAttr {
    pub location: u32,
    pub components: u8,
    pub is_int: bool,
    pub gpr_base: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VfdDecodeSlot {
    pub slot: u8,
    pub location: u32,
    pub components: u8,
    pub is_int: bool,
    pub gpr_base: u8,
    pub writemask: u8,
    pub regid: u32,
    pub vfd_dest_cntl: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VfdLayout {
    pub slots: Vec<VfdDecodeSlot>,
    pub vertex_index_gpr: Option<u8>,
    pub instance_index_gpr: Option<u8>,
    pub next_free_gpr: u8,
    pub vfd_cntl_0: u32,
    pub vfd_cntl_1: u32,
}

impl VfdLayout {
    pub fn build(attrs: &[VsInputAttr], use_vertex_index: bool, use_instance_index: bool) -> Self {
        let mut sorted: Vec<VsInputAttr> = attrs.to_vec();
        sorted.sort_by_key(|a| a.location);

        let mut slots = Vec::with_capacity(sorted.len());
        let mut next_gpr: u8 = 0;

        for (i, attr) in sorted.iter().enumerate() {
            let comps = attr.components.clamp(1, 4);
            let mask = (1u8 << comps) - 1;
            let gpr = next_gpr;
            next_gpr = next_gpr.saturating_add(1);
            let rid = regid(gpr as u32, 0);
            slots.push(VfdDecodeSlot {
                slot: i as u8,
                location: attr.location,
                components: comps,
                is_int: attr.is_int,
                gpr_base: gpr,
                writemask: mask,
                regid: rid,
                vfd_dest_cntl: (mask as u32 & 0xf) | ((rid & 0xff) << 4),
            });
        }

        let vertex_index_gpr = if use_vertex_index {
            let g = next_gpr;
            next_gpr = next_gpr.saturating_add(1);
            Some(g)
        } else {
            None
        };

        let instance_index_gpr = if use_instance_index {
            let g = next_gpr;
            next_gpr = next_gpr.saturating_add(1);
            Some(g)
        } else {
            None
        };

        let cnt = slots.len() as u32;
        let vfd_cntl_0 = (cnt & 0x3f) | ((cnt & 0x3f) << 8);
        let vtx_rid = vertex_index_gpr.map(|g| regid(g as u32, 0)).unwrap_or(REGID_UNUSED);
        let inst_rid = instance_index_gpr.map(|g| regid(g as u32, 0)).unwrap_or(REGID_UNUSED);
        let vfd_cntl_1 = (vtx_rid & 0xff)
            | ((inst_rid & 0xff) << 8)
            | (REGID_UNUSED << 16)
            | (REGID_UNUSED << 24);

        Self {
            slots,
            vertex_index_gpr,
            instance_index_gpr,
            next_free_gpr: next_gpr,
            vfd_cntl_0,
            vfd_cntl_1,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InterpMode {
    Smooth = 0,
    Flat = 1,
    NoPerspective = 2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplaceMode {
    None = 0,
    CoordU = 1,
    CoordV = 2,
    ZeroOne = 3,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VaryingSpec {
    pub location: u32,
    pub components: u8,
    pub interp: InterpMode,
    pub replace: ReplaceMode,
    pub gpr_base: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VaryingSlot {
    pub location: u32,
    pub components: u8,
    pub interp: InterpMode,
    pub vs_gpr_base: u8,
    pub vpc_loc: u8,
    pub fs_gpr_base: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkedVaryings {
    pub varyings: Vec<VaryingSlot>,
    pub pos_vpc_loc: u8,
    pub stride_in_vpc: u8,
    pub num_nonpos_scalar: u8,
    pub sp_vs_output_cntl: u32,
    pub sp_vs_out_reg: Vec<u32>,
    pub sp_vs_vpc_dst_reg: Vec<u32>,
    pub vpc_vs_cntl: u32,
    pub vpc_ps_cntl: u32,
    pub vpc_varying_interp_mode: [u32; 8],
    pub vpc_varying_ps_repl_mode: [u32; 8],
    pub sp_fs_mrt_reg: [u32; 8],
}

#[inline]
pub const fn pack_sp_vs_out_reg(reg_a: u32, mask_a: u32, reg_b: u32, mask_b: u32) -> u32 {
    (reg_a & 0xff)
        | ((mask_a & 0xf) << 8)
        | ((reg_b & 0xff) << 16)
        | ((mask_b & 0xf) << 24)
}

#[inline]
pub const fn pack_sp_vs_vpc_dst_reg(loc0: u32, loc1: u32, loc2: u32, loc3: u32) -> u32 {
    (loc0 & 0xff) | ((loc1 & 0xff) << 8) | ((loc2 & 0xff) << 16) | ((loc3 & 0xff) << 24)
}

#[inline]
pub const fn pack_vpc_vs_cntl(stride_in_vpc: u32, pos_loc: u32) -> u32 {
    (stride_in_vpc & 0xff) | ((pos_loc & 0xff) << 8) | (0xff << 16)
}

#[inline]
pub const fn pack_vpc_ps_cntl(num_nonpos_var: u32, varying: bool) -> u32 {
    (num_nonpos_var & 0xff) | (0xff << 8) | ((varying as u32) << 16) | (0xff << 24)
}

pub fn link_vs_fs_varyings(vs_outs: &[VaryingSpec], fs_ins: &[VaryingSpec]) -> LinkedVaryings {
    let mut vs_map: BTreeMap<u32, VaryingSpec> = BTreeMap::new();
    for v in vs_outs {
        vs_map.insert(v.location, *v);
    }

    let mut fs_sorted: Vec<VaryingSpec> = fs_ins.to_vec();
    fs_sorted.sort_by_key(|v| v.location);

    let pos_vpc_loc: u8 = 0;
    let mut next_vpc_loc: u8 = 4;
    let mut vpc_varying_interp_mode = [0u32; 8];
    let mut vpc_varying_ps_repl_mode = [0u32; 8];

    let mut varyings = Vec::new();
    let mut vs_out_pairs: Vec<(u32, u32, u8)> = vec![(regid(1, 0), 0xf, pos_vpc_loc)];

    for fin in &fs_sorted {
        if let Some(vout) = vs_map.get(&fin.location) {
            let comps = fin.components.min(vout.components).clamp(1, 4);
            let vpc_loc = next_vpc_loc;
            let mask = (1u32 << comps) - 1;
            let interp = fin.interp;

            for c in 0..comps {
                let sidx = (vpc_loc + c - 4) as usize;
                let reg_idx = sidx / 16;
                let bit_shift = (sidx % 16) * 2;
                if reg_idx < 8 {
                    vpc_varying_interp_mode[reg_idx] |= (interp as u32 & 0x3) << bit_shift;
                    vpc_varying_ps_repl_mode[reg_idx] |= (fin.replace as u32 & 0x3) << bit_shift;
                }
            }

            varyings.push(VaryingSlot {
                location: fin.location,
                components: comps,
                interp,
                vs_gpr_base: vout.gpr_base,
                vpc_loc,
                fs_gpr_base: fin.gpr_base,
            });
            vs_out_pairs.push((regid(vout.gpr_base as u32, 0), mask, vpc_loc));
            next_vpc_loc = next_vpc_loc.saturating_add(comps);
        }
    }

    let mut sp_vs_out_reg = Vec::new();
    for chunk in vs_out_pairs.chunks(2) {
        let (ra, ma, _) = chunk[0];
        let (rb, mb, _) = if chunk.len() > 1 {
            chunk[1]
        } else {
            (REGID_UNUSED, 0, 0xff)
        };
        sp_vs_out_reg.push(pack_sp_vs_out_reg(ra, ma, rb, mb));
    }

    let mut sp_vs_vpc_dst_reg = Vec::new();
    for chunk in vs_out_pairs.chunks(4) {
        let l0 = chunk[0].2 as u32;
        let l1 = chunk.get(1).map(|x| x.2 as u32).unwrap_or(0xff);
        let l2 = chunk.get(2).map(|x| x.2 as u32).unwrap_or(0xff);
        let l3 = chunk.get(3).map(|x| x.2 as u32).unwrap_or(0xff);
        sp_vs_vpc_dst_reg.push(pack_sp_vs_vpc_dst_reg(l0, l1, l2, l3));
    }

    let num_nonpos_scalar = next_vpc_loc.saturating_sub(4);
    let total_outs = vs_out_pairs.len() as u32;
    LinkedVaryings {
        varyings,
        pos_vpc_loc,
        stride_in_vpc: next_vpc_loc,
        num_nonpos_scalar,
        sp_vs_output_cntl: (total_outs & 0x3f) | ((total_outs & 0x3f) << 8),
        sp_vs_out_reg,
        sp_vs_vpc_dst_reg,
        vpc_vs_cntl: pack_vpc_vs_cntl(next_vpc_loc as u32, pos_vpc_loc as u32),
        vpc_ps_cntl: pack_vpc_ps_cntl(num_nonpos_scalar as u32, num_nonpos_scalar > 0),
        vpc_varying_interp_mode,
        vpc_varying_ps_repl_mode,
        sp_fs_mrt_reg: [0u32; 8],
    }
}

/// Emit FS interpolation instruction(s) using Mesa-verified `bary_f` or `ldlv`.
pub fn emit_fs_bary_interp(
    dst_gpr: u8,
    vpc_loc: u8,
    components: u8,
    is_last_ei: bool,
    mode: InterpMode,
) -> Vec<u64> {
    let comps = components.clamp(1, 4);
    let repeat = comps - 1;
    let dst_regid = regid(dst_gpr as u32, 0) as u8;
    let ij_regid = regid(0, 0) as u8;

    let insn = match mode {
        InterpMode::Flat => ldlv(dst_regid, vpc_loc as u16, comps),
        InterpMode::Smooth | InterpMode::NoPerspective => {
            bary_f(dst_regid, vpc_loc as u16, ij_regid, repeat, is_last_ei, false)
        }
    };
    vec![insn]
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FsSysValues {
    pub ij_persp_regid: u32,
    pub frag_coord_regid: Option<u32>,
    pub front_facing_regid: Option<u32>,
    pub point_coord_vpc_loc: Option<u8>,
}

impl FsSysValues {
    pub fn assign(use_frag_coord: bool, use_front_facing: bool, use_point_coord: bool) -> Self {
        let mut next_gpr = 0u32;
        let ij_persp_regid = regid(next_gpr, 0);
        next_gpr += 1;
        let frag_coord_regid = if use_frag_coord {
            let r = regid(next_gpr, 0);
            next_gpr += 1;
            Some(r)
        } else {
            None
        };
        let front_facing_regid = if use_front_facing {
            Some(regid(next_gpr, 0))
        } else {
            None
        };
        let point_coord_vpc_loc = if use_point_coord { Some(0) } else { None };
        Self {
            ij_persp_regid,
            frag_coord_regid,
            front_facing_regid,
            point_coord_vpc_loc,
        }
    }
}

#[inline]
pub const fn pack_fs_mrt_reg(gpr_base: u8, components: u8, is_int: bool) -> u32 {
    let rid = regid(gpr_base as u32, 0) & 0xff;
    let mask = ((1u32 << components) - 1) & 0xf;
    let int_bit = (is_int as u32) << 12;
    rid | (mask << 8) | int_bit
}

#[inline]
pub const fn pack_fs_output_cntl(has_frag_depth: bool, depth_gpr: u8) -> u32 {
    let z_rid = if has_frag_depth {
        regid(depth_gpr as u32, 0) & 0xff
    } else {
        REGID_UNUSED
    };
    (z_rid << 8) | (REGID_UNUSED << 16) | (REGID_UNUSED << 24)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FsOutputLayout {
    pub mrt_regs: [u32; 8],
    pub mrt_mask: u8,
    pub output_cntl: u32,
}

impl FsOutputLayout {
    pub fn build(mrts: &[(u8, u8, u8, bool)], frag_depth_gpr: Option<u8>) -> Self {
        let mut mrt_regs = [0u32; 8];
        let mut mrt_mask = 0u8;
        for &(loc, gpr, comps, is_int) in mrts {
            if (loc as usize) < 8 {
                mrt_regs[loc as usize] = pack_fs_mrt_reg(gpr, comps.clamp(1, 4), is_int);
                mrt_mask |= 1u8 << loc;
            }
        }
        let output_cntl = match frag_depth_gpr {
            Some(g) => pack_fs_output_cntl(true, g),
            None => pack_fs_output_cntl(false, 0),
        };
        Self {
            mrt_regs,
            mrt_mask,
            output_cntl,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DescriptorKind {
    UniformBuffer,
    StorageBuffer,
    CombinedImageSampler,
    SampledImage,
    Sampler,
    StorageImage,
    PushConstant,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DescriptorBinding {
    pub set: u32,
    pub binding: u32,
    pub kind: DescriptorKind,
    pub array_len: u32,
    pub bindless_base: u8,
    pub desc_slot: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShaderResourceLayout {
    pub bindings: Vec<DescriptorBinding>,
    pub bindless_base_regs: [u32; SP_GFX_BINDLESS_MAX_BASES as usize],
    pub push_constant_dwords: u32,
}

impl ShaderResourceLayout {
    pub fn from_bindings(raw: &[(u32, u32, DescriptorKind, u32)], push_const_bytes: u32) -> Self {
        let mut bindings = Vec::with_capacity(raw.len());
        let mut slot_cursors = [0u16; SP_GFX_BINDLESS_MAX_BASES as usize];

        for &(set, binding, kind, array_len) in raw {
            let count = array_len.max(1);
            let bindless_base = (set as u8).min(SP_GFX_BINDLESS_MAX_BASES - 1);
            let desc_slot = if kind == DescriptorKind::PushConstant {
                0
            } else {
                let s = slot_cursors[bindless_base as usize];
                slot_cursors[bindless_base as usize] = s.saturating_add(count as u16);
                s
            };
            bindings.push(DescriptorBinding {
                set,
                binding,
                kind,
                array_len: count,
                bindless_base,
                desc_slot,
            });
        }

        let mut bindless_base_regs = [0u32; SP_GFX_BINDLESS_MAX_BASES as usize];
        for (i, r) in bindless_base_regs.iter_mut().enumerate() {
            *r = SP_GFX_BINDLESS_BASE_0 + (i as u32) * 2;
        }

        let push_constant_dwords = ((push_const_bytes + 3) / 4).min(SP_SHARED_CONSTANT_MAX_DWORDS);
        Self {
            bindings,
            bindless_base_regs,
            push_constant_dwords,
        }
    }

    pub fn lookup(&self, set: u32, binding: u32) -> Option<&DescriptorBinding> {
        self.bindings
            .iter()
            .find(|b| b.set == set && b.binding == binding)
    }

    #[inline]
    pub const fn shared_constant_reg(&self) -> u32 {
        SP_SHARED_CONSTANT_GFX
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_3attr_vs_linked_with_textured_lit_fs() {
        let vs_attrs = [
            VsInputAttr { location: 0, components: 3, is_int: false, gpr_base: 0 },
            VsInputAttr { location: 1, components: 3, is_int: false, gpr_base: 1 },
            VsInputAttr { location: 2, components: 2, is_int: false, gpr_base: 2 },
        ];
        let vfd = VfdLayout::build(&vs_attrs, true, true);
        assert_eq!(vfd.slots.len(), 3);
        assert_eq!(vfd.vertex_index_gpr, Some(3));
        assert_eq!(vfd.instance_index_gpr, Some(4));

        let vs_outs = [
            VaryingSpec { location: 1, components: 3, interp: InterpMode::Smooth, replace: ReplaceMode::None, gpr_base: 2 },
            VaryingSpec { location: 2, components: 2, interp: InterpMode::Smooth, replace: ReplaceMode::None, gpr_base: 3 },
        ];
        let fs_ins = [
            VaryingSpec { location: 1, components: 3, interp: InterpMode::Smooth, replace: ReplaceMode::None, gpr_base: 1 },
            VaryingSpec { location: 2, components: 2, interp: InterpMode::Smooth, replace: ReplaceMode::None, gpr_base: 2 },
        ];
        let linked = link_vs_fs_varyings(&vs_outs, &fs_ins);
        assert_eq!(linked.num_nonpos_scalar, 5);
        assert_eq!(linked.stride_in_vpc, 9);

        let i_normal = emit_fs_bary_interp(1, 4, 3, false, InterpMode::Smooth);
        let i_uv = emit_fs_bary_interp(2, 7, 2, true, InterpMode::Smooth);
        assert_eq!((i_normal[0] >> 47) & 1, 0);
        assert_eq!((i_uv[0] >> 47) & 1, 1);

        let i_flat = emit_fs_bary_interp(3, 9, 1, true, InterpMode::Flat);
        assert_eq!((i_flat[0] >> 61) & 0x7, 6);
        assert_eq!((i_flat[0] >> 54) & 0x1f, 0b11111); // exact Mesa ldlv!

        let res = ShaderResourceLayout::from_bindings(
            &[
                (0, 0, DescriptorKind::UniformBuffer, 1),
                (0, 1, DescriptorKind::CombinedImageSampler, 1),
            ],
            64,
        );
        assert_eq!(res.lookup(0, 0).unwrap().desc_slot, 0);
        assert_eq!(res.lookup(0, 1).unwrap().desc_slot, 1);
        assert_eq!(res.push_constant_dwords, 16);
    }
}
