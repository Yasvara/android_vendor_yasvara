//! Zero-dependency Adreno Gen8 (`ir3` / A825) 64-bit binary shader disassembler
//! and hardware invariant verifier.
//!
//! Harmonized bit-for-bit with `crate::{cat01, alu, mem_tex}` and Mesa
//! `ir3-{common,cat0..cat7}.xml`.

use crate::cat01::{BIT_EQ, BIT_JP, BIT_UL};
use crate::{BIT_SS, BIT_SY};
use std::fmt::Write;

/// Summary statistics returned by [`validate_program`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidationStats {
    pub instr_count: usize,
    pub cat_counts: [usize; 8],
    pub max_gpr_used: u8,
    pub max_const_used: u16,
    pub sy_count: usize,
    pub ss_count: usize,
    pub has_end: bool,
    pub has_preamble: bool,
}

#[inline]
fn sign_ext_13(v: u16) -> i16 {
    let raw = v & 0x1fff;
    if raw & 0x1000 != 0 {
        (raw | 0xe000) as i16
    } else {
        raw as i16
    }
}

#[inline]
fn sign_ext_11(v: u16) -> i16 {
    let raw = v & 0x07ff;
    if raw & 0x0400 != 0 {
        (raw | 0xf800) as i16
    } else {
        raw as i16
    }
}

#[inline]
fn format_reg(regid: u8, half: bool) -> String {
    if regid == 0xf4 {
        return "a0.x".into();
    }
    if regid == 0xf5 {
        return "a1.x".into();
    }
    if regid >= 248 && regid <= 251 {
        return format!("p0.{}", ['x', 'y', 'z', 'w'][(regid & 3) as usize]);
    }
    let prefix = if half { "hr" } else { "r" };
    let r = regid >> 2;
    let c = match regid & 0x3 {
        0 => 'x',
        1 => 'y',
        2 => 'z',
        _ => 'w',
    };
    format!("{prefix}{r}.{c}")
}

#[inline]
fn cat1_type_name(t: u64) -> (&'static str, bool) {
    match t & 0x7 {
        0 => ("f16", true),
        1 => ("f32", false),
        2 => ("u16", true),
        3 => ("u32", false),
        4 => ("s16", true),
        5 => ("s32", false),
        6 => ("u8", true),
        _ => ("s8", true),
    }
}

#[inline]
fn format_multisrc(raw: u16, half: bool, signed_imm: bool) -> String {
    match (raw >> 11) & 0x7 {
        0b010 => {
            let c = raw & 0x7ff;
            format!("c{}.{}", c >> 2, ['x', 'y', 'z', 'w'][(c & 3) as usize])
        }
        0b100 => {
            if signed_imm {
                format!("{}", sign_ext_11(raw))
            } else {
                format!("{}", raw & 0x7ff)
            }
        }
        _ => format_reg((raw & 0xff) as u8, half),
    }
}

#[inline]
fn format_cat3src(raw: u16, half: bool) -> String {
    match (raw >> 11) & 0x3 {
        0b10 => {
            let c = raw & 0x7ff;
            format!("c{}.{}", c >> 2, ['x', 'y', 'z', 'w'][(c & 3) as usize])
        }
        _ => format_reg((raw & 0xff) as u8, half),
    }
}

#[inline]
fn cat6_type_name(t: u64) -> &'static str {
    match t & 0x7 {
        0 => "f16",
        1 => "f32",
        2 => "u16",
        3 => "u32",
        4 => "s16",
        5 => "s32",
        6 => "u8",
        _ => "s8",
    }
}

fn push_common_flags(word: u64, cat: u64, out: &mut String, include_rpt: bool) {
    if word & BIT_SY != 0 {
        out.push_str("(sy)");
    }
    if word & BIT_SS != 0 {
        out.push_str("(ss)");
    }
    if word & BIT_JP != 0 {
        out.push_str("(jp)");
    }
    if cat == 1 && (word & BIT_UL != 0) {
        out.push_str("(ul)");
    }
    if cat == 0 && (word & BIT_EQ != 0) {
        out.push_str("(eq)");
    }
    if include_rpt {
        let rpt = if cat == 0 {
            (word >> 40) & 0x7
        } else {
            (word >> 40) & 0x3
        };
        if rpt > 0 {
            let _ = write!(out, "(rpt{rpt})");
        }
    }
}

fn disasm_cat0(word: u64) -> String {
    let opc = (word >> 55) & 0xf;
    let opc_hi = (word >> 49) & 0x7;
    let brtype = (word >> 37) & 0x7;
    let comp1 = ((word >> 53) & 0x3) as usize;
    let inv1 = ((word >> 52) & 1) != 0;
    let rel = (word & 0xffff_ffff) as u32 as i32;
    let p_ch = ['x', 'y', 'z', 'w'][comp1];
    let bang = if inv1 { "!" } else { "" };

    let mut s = String::new();
    push_common_flags(word, 0, &mut s, opc == 0);
    match (opc_hi, opc) {
        (0, 0b0000) => s.push_str("nop"),
        (0, 0b0001) => {
            let mn = match brtype {
                0 => "br",
                1 => "brao",
                2 => "braa",
                3 => "brac",
                4 => "bany",
                5 => "ball",
                _ => "br.unk",
            };
            let _ = write!(s, "{mn} {bang}p0.{p_ch}, #{rel}");
        }
        (0, 0b0010) => {
            let _ = write!(s, "jump #{rel}");
        }
        (0, 0b0011) => {
            let _ = write!(s, "call #{rel}");
        }
        (0, 0b0100) => s.push_str("ret"),
        (0, 0b0101) => {
            let _ = write!(s, "kill {bang}p0.{p_ch}");
        }
        (0, 0b0110) => s.push_str("end"),
        (0, 0b1001) => s.push_str("chmask"),
        (1, 0b0101) => {
            let _ = write!(s, "getone #{rel}");
        }
        (1, 0b0111) => {
            let _ = write!(s, "shps #{rel}");
        }
        (1, 0b1000) => s.push_str("shpe"),
        (1, 0b1101) => s.push_str("predt"),
        (1, 0b1110) => s.push_str("predf"),
        (1, 0b1111) => s.push_str("prede"),
        _ => {
            let _ = write!(s, "cat0.opc{opc}_{opc_hi} 0x{word:016x}");
        }
    }
    s
}

fn disasm_cat1(word: u64) -> String {
    let opc = (word >> 57) & 0x3;
    let (src_ty_name, src_half) = cat1_type_name(word >> 50);
    let (dst_ty_name, dst_half) = cat1_type_name(word >> 46);
    let dst_reg = ((word >> 32) & 0xff) as u8;

    let mut s = String::new();
    push_common_flags(word, 1, &mut s, opc == 0);

    if opc == 0b11 {
        let w = (((word >> 40) & 0x3) + 1) * 32;
        let _ = write!(s, "movmsk.w{w} {}", format_reg(dst_reg, false));
        return s;
    }
    if opc == 0b10 {
        let sub = (word >> 40) & 0x3;
        let mn = match sub {
            0 => "swz",
            1 => "gat",
            2 => "sct",
            _ => "cat1.multi",
        };
        let _ = write!(s, "{mn}.{src_ty_name}{dst_ty_name} {}", format_reg(dst_reg, dst_half));
        return s;
    }

    let src_mode = (word >> 53) & 0x3;
    let mnemonic = if dst_reg == 0xf4 {
        "mova"
    } else if dst_reg == 0xf5 {
        "mova1"
    } else if src_ty_name == dst_ty_name {
        "mov"
    } else {
        "cov"
    };
    let dst_str = format_reg(dst_reg, dst_half);
    let src_str = match src_mode {
        0b00 => format_reg((word & 0xff) as u8, src_half),
        0b01 => {
            let c = (word & 0x7ff) as u16;
            format!("c{}.{}", c >> 2, ['x', 'y', 'z', 'w'][(c & 3) as usize])
        }
        0b10 => {
            let imm = word as u32;
            if src_ty_name == "f32" {
                format!("{:.6} (0x{imm:08x})", f32::from_bits(imm))
            } else {
                format!("0x{imm:08x} ({imm})")
            }
        }
        _ => format!("a0.x+{}", (word & 0x7ff) as u16),
    };
    let _ = write!(s, "{mnemonic}.{src_ty_name}{dst_ty_name} {dst_str}, {src_str}");
    s
}

fn disasm_cat2(word: u64) -> String {
    let opc = (word >> 53) & 0x3f;
    let full = (word >> 52) & 1 != 0;
    let half = !full;
    let sat = (word >> 51) & 1 != 0;
    let ei = (word >> 47) & 1 != 0;
    let src1_r = (word >> 43) & 1 != 0;
    let dst_reg = ((word >> 32) & 0xff) as u8;
    let src2 = ((word >> 16) & 0xffff) as u16;
    let src1 = (word & 0xffff) as u16;

    let mut s = String::new();
    push_common_flags(word, 2, &mut s, true);

    if opc == 0b111001 {
        let flat = (word >> 50) & 1 != 0;
        let op_name = if flat { "flat.b" } else { "bary.f" };
        let ei_str = if ei { "(ei)" } else { "" };
        let r_str = if src1_r { "(r)" } else { "" };
        let loc = src1 & 0x7ff;
        let _ = write!(
            s,
            "{op_name} {ei_str}{}, {r_str}{loc}, {}",
            format_reg(dst_reg, half),
            format_reg((src2 & 0xff) as u8, half)
        );
        return s;
    }

    if matches!(opc, 5 | 20 | 21) {
        let ty = match opc {
            5 => "f",
            20 => "u",
            _ => "s",
        };
        let cond = match (word >> 48) & 0x7 {
            0 => "lt",
            1 => "le",
            2 => "gt",
            3 => "ge",
            4 => "eq",
            5 => "ne",
            _ => "unk",
        };
        let _ = write!(
            s,
            "cmps.{ty}.{cond} {}, {}, {}",
            format_reg(dst_reg, half),
            format_multisrc(src1, half, opc == 21),
            format_multisrc(src2, half, opc == 21)
        );
        return s;
    }

    let (op_name, signed_imm) = match opc {
        0 => ("add.f", false),
        1 => ("min.f", false),
        2 => ("max.f", false),
        3 => ("mul.f", false),
        4 => ("sign.f", false),
        6 => ("absneg.f", false),
        7 => ("cmpv.f", false),
        9 => ("floor.f", false),
        10 => ("ceil.f", false),
        11 => ("rndne.f", false),
        12 => ("rndaz.f", false),
        13 => ("trunc.f", false),
        16 => ("add.u", false),
        17 => ("add.s", true),
        18 => ("sub.u", false),
        19 => ("sub.s", true),
        22 => ("min.u", false),
        23 => ("min.s", true),
        24 => ("max.u", false),
        25 => ("max.s", true),
        26 => ("absneg.s", true),
        28 => ("and.b", false),
        29 => ("or.b", false),
        30 => ("not.b", false),
        31 => ("xor.b", false),
        48 => ("mul.u24", false),
        49 => ("mul.s24", true),
        50 => ("mull.u", false),
        51 => ("bfrev.b", false),
        52 => ("clz.s", true),
        53 => ("clz.b", false),
        54 => ("shl.b", false),
        55 => ("shr.b", false),
        56 => ("ashr.b", true),
        61 => ("cbits.b", false),
        _ => ("cat2.unk", false),
    };

    let sat_str = if sat { "(sat)" } else { "" };
    let _ = write!(
        s,
        "{op_name}{sat_str} {}, {}, {}",
        format_reg(dst_reg, half),
        format_multisrc(src1, half, signed_imm),
        format_multisrc(src2, half, signed_imm)
    );
    s
}

fn disasm_cat3(word: u64) -> String {
    let opc = (word >> 55) & 0x1f;
    let src2_gpr = ((word >> 47) & 0xff) as u8;
    let dst_reg = ((word >> 32) & 0xff) as u8;
    let src3 = ((word >> 16) & 0x1fff) as u16;
    let src1 = (word & 0x1fff) as u16;

    let mut s = String::new();
    push_common_flags(word, 3, &mut s, true);

    let op_name = match opc {
        0 => "mad.u16",
        4 => "mad.u24",
        5 => "mad.s24",
        6 => "mad.f16",
        7 => "mad.f32",
        8 => "sel.b16",
        9 => "sel.b32",
        11 => "sel.s32",
        13 => "sel.f32",
        21 => "dp2acc",
        22 => "dp4acc",
        _ => "cat3.unk",
    };

    let _ = write!(
        s,
        "{op_name} {}, {}, {}, {}",
        format_reg(dst_reg, false),
        format_cat3src(src1, false),
        format_reg(src2_gpr, false),
        format_cat3src(src3, false)
    );
    s
}

fn disasm_cat4(word: u64) -> String {
    let opc = (word >> 53) & 0x3f;
    let full = (word >> 52) & 1 != 0;
    let half = !full;
    let dst_reg = ((word >> 32) & 0xff) as u8;
    let src1 = (word & 0xffff) as u16;

    let mut s = String::new();
    push_common_flags(word, 4, &mut s, true);

    let op_name = match opc {
        0 => "rcp",
        1 => "rsq",
        2 => "log2",
        3 => "exp2",
        4 => "sin",
        5 => "cos",
        6 => "sqrt",
        9 => "hrsq",
        10 => "hlog2",
        11 => "hexp2",
        _ => "cat4.unk",
    };

    let _ = write!(
        s,
        "{op_name} {}, {}",
        format_reg(dst_reg, half),
        format_multisrc(src1, half, false)
    );
    s
}

fn disasm_cat5(word: u64) -> String {
    let opc = (word >> 54) & 0x1f;
    let bindless = (word >> 51) & 1 != 0;
    let dst_reg = ((word >> 32) & 0xff) as u8;

    let mut s = String::new();
    push_common_flags(word, 5, &mut s, false);

    let op_name = match opc {
        0 => "isam",
        3 => "sam",
        4 => "samb",
        5 => "saml",
        10 => "getsize",
        14 => "dsx",
        15 => "dsy",
        24 => "dsxpp.1",
        25 => "dsypp.1",
        _ => "cat5.unk",
    };

    let bl = if bindless { ".bindless" } else { "" };
    let _ = write!(s, "{op_name}{bl} {}", format_reg(dst_reg, false));
    s
}

fn disasm_cat6(word: u64) -> String {
    let opc = (word >> 54) & 0x1f;
    let mode = (word >> 52) & 0x3;
    let ty = cat6_type_name(word >> 49);
    let dwords = (word >> 24) & 0x7;

    let mut s = String::new();
    push_common_flags(word, 6, &mut s, false);

    if opc == 0 && (mode == 0b10 || mode == 0b11) && ((word >> 14) & 0x3f) == 0b011110 {
        let dst_reg = ((word >> 32) & 0xff) as u8;
        let name = if mode == 0b11 { "ldc.k" } else { "ldc" };
        let _ = write!(s, "{name}.{ty} {}", format_reg(dst_reg, false));
        return s;
    }

    match opc {
        0 => {
            let dst_reg = ((word >> 32) & 0xff) as u8;
            let addr_reg = ((word >> 14) & 0xff) as u8;
            let off = sign_ext_13(((word >> 1) & 0x1fff) as u16);
            let _ = write!(
                s,
                "ldg.{ty} {}, g[{} + {off}], {dwords}",
                format_reg(dst_reg, false),
                format_reg(addr_reg, false)
            );
        }
        1 => {
            let dst_reg = ((word >> 32) & 0xff) as u8;
            let _ = write!(s, "ldl.{ty} {}, {dwords}", format_reg(dst_reg, false));
        }
        2 => {
            let dst_reg = ((word >> 32) & 0xff) as u8;
            let _ = write!(s, "ldp.{ty} {}, {dwords}", format_reg(dst_reg, false));
        }
        3 => {
            let addr_reg = ((word >> 41) & 0xff) as u8;
            let off_lo = ((word >> 32) & 0xff) as u16;
            let off_hi = ((word >> 9) & 0x1f) as u16;
            let off = sign_ext_13(off_lo | (off_hi << 8));
            let val_reg = ((word >> 1) & 0xff) as u8;
            let _ = write!(
                s,
                "stg.{ty} g[{} + {off}], {}, {dwords}",
                format_reg(addr_reg, false),
                format_reg(val_reg, false)
            );
        }
        4 => {
            let val_reg = ((word >> 1) & 0xff) as u8;
            let _ = write!(s, "stl.{ty} {}, {dwords}", format_reg(val_reg, false));
        }
        5 => {
            let val_reg = ((word >> 1) & 0xff) as u8;
            let _ = write!(s, "stp.{ty} {}, {dwords}", format_reg(val_reg, false));
        }
        16..=26 => {
            let dst_reg = ((word >> 32) & 0xff) as u8;
            let scope = if (word >> 52) & 1 != 0 { "g" } else { "l" };
            let _ = write!(s, "atomic.{scope}.{ty} {}", format_reg(dst_reg, false));
        }
        31 => {
            let dst_reg = ((word >> 32) & 0xff) as u8;
            let _ = write!(s, "ldlv.{ty} {}, {dwords}", format_reg(dst_reg, false));
        }
        _ => {
            let _ = write!(s, "cat6.opc{opc}.{ty} 0x{word:016x}");
        }
    }
    s
}

fn disasm_cat7(word: u64) -> String {
    let opc = (word >> 55) & 0xf;
    if opc == 1 {
        "fence.g.l.r.w".into()
    } else {
        format!("cat7.opc{opc} 0x{word:016x}")
    }
}

/// Disassemble a single 64-bit Adreno Gen8 `ir3` instruction word.
pub fn disassemble_instr(word: u64) -> String {
    match word >> 61 {
        0 => disasm_cat0(word),
        1 => disasm_cat1(word),
        2 => disasm_cat2(word),
        3 => disasm_cat3(word),
        4 => disasm_cat4(word),
        5 => disasm_cat5(word),
        6 => disasm_cat6(word),
        7 => disasm_cat7(word),
        _ => format!("unknown 0x{word:016x}"),
    }
}

/// Disassemble a full `ir3` shader program with 4-digit PC indices.
pub fn disassemble_program(code: &[u64]) -> String {
    let mut out = String::new();
    for (pc, &word) in code.iter().enumerate() {
        let _ = writeln!(out, "{pc:04}: [0x{word:016x}] {}", disassemble_instr(word));
    }
    out
}

#[inline]
fn record_gpr(regid: u8, max_gpr: &mut u8, pc: usize, errors: &mut Vec<String>) {
    // Allow special scalar encodings (a0/a1 = 0xf4/0xf5, p0 = 0xf8..0xfb, r63 = 0xfc..0xff)
    // and shared GPRs (r48.x..r55.w = 192..=223, used for WGID and preamble constants).
    if regid >= 244 || (192..=223).contains(&regid) {
        return;
    }
    if regid > 191 {
        errors.push(format!("pc {pc:04}: GPR index {regid} exceeds scalar max 191"));
    } else if regid > *max_gpr {
        *max_gpr = regid;
    }
}

#[inline]
fn record_const(c: u16, max_const: &mut u16) {
    if c > *max_const {
        *max_const = c;
    }
}

/// Verify Adreno Gen8 `ir3` hardware invariants across a shader binary.
pub fn validate_program(code: &[u64]) -> Result<ValidationStats, Vec<String>> {
    let mut errors = Vec::new();
    if code.is_empty() {
        return Err(vec!["program is empty".to_string()]);
    }

    let mut stats = ValidationStats {
        instr_count: code.len(),
        cat_counts: [0; 8],
        max_gpr_used: 0,
        max_const_used: 0,
        sy_count: 0,
        ss_count: 0,
        has_end: false,
        has_preamble: false,
    };

    let mut preamble_depth: isize = 0;
    let mut pending_sy = false;
    let mut pending_ss = false;
    let mut end_seen = false;

    for (pc, &word) in code.iter().enumerate() {
        let cat = (word >> 61) as usize;
        stats.cat_counts[cat] += 1;

        if word & BIT_SY != 0 {
            stats.sy_count += 1;
            pending_sy = false;
        }
        if word & BIT_SS != 0 {
            stats.ss_count += 1;
            pending_ss = false;
        }

        match cat {
            0 => {
                let opc = (word >> 55) & 0xf;
                let opc_hi = (word >> 49) & 0x7;
                match (opc_hi, opc) {
                    (0, 0b0001) | (0, 0b0010) | (0, 0b0011) | (1, 0b0101) => {
                        let rel = (word & 0xffff_ffff) as u32 as i32;
                        let target = (pc as isize) + (rel as isize);
                        if target < 0 || target >= (code.len() as isize) {
                            errors.push(format!(
                                "pc {pc:04}: branch/jump target {target} out of bounds (0..{})",
                                code.len()
                            ));
                        }
                    }
                    (0, 0b0110) => {
                        stats.has_end = true;
                        end_seen = true;
                        if pending_sy {
                            errors.push(format!(
                                "pc {pc:04}: un-synced cat5/cat6 load before end (missing (sy))"
                            ));
                        }
                        if pending_ss {
                            errors.push(format!(
                                "pc {pc:04}: un-synced cat4 SFU op before end (missing (ss))"
                            ));
                        }
                    }
                    (1, 0b0111) => {
                        stats.has_preamble = true;
                        preamble_depth += 1;
                    }
                    (1, 0b1000) => {
                        preamble_depth -= 1;
                        if preamble_depth < 0 {
                            errors.push(format!("pc {pc:04}: unmatched shpe without preceding shps"));
                            preamble_depth = 0;
                        }
                    }
                    _ => {}
                }
            }
            1 => {
                let opc = (word >> 57) & 0x3;
                let dst = ((word >> 32) & 0xff) as u8;
                if opc == 0 {
                    record_gpr(dst, &mut stats.max_gpr_used, pc, &mut errors);
                    match (word >> 53) & 0x3 {
                        0b00 => record_gpr((word & 0xff) as u8, &mut stats.max_gpr_used, pc, &mut errors),
                        0b01 => record_const((word & 0x7ff) as u16, &mut stats.max_const_used),
                        _ => {}
                    }
                }
            }
            2 => {
                let dst = ((word >> 32) & 0xff) as u8;
                record_gpr(dst, &mut stats.max_gpr_used, pc, &mut errors);
                for src in [(word & 0xffff) as u16, ((word >> 16) & 0xffff) as u16] {
                    match (src >> 11) & 0x7 {
                        0b010 => record_const(src & 0x7ff, &mut stats.max_const_used),
                        0b100 => {}
                        _ => record_gpr((src & 0xff) as u8, &mut stats.max_gpr_used, pc, &mut errors),
                    }
                }
            }
            3 => {
                let dst = ((word >> 32) & 0xff) as u8;
                let s2 = ((word >> 47) & 0xff) as u8;
                record_gpr(dst, &mut stats.max_gpr_used, pc, &mut errors);
                record_gpr(s2, &mut stats.max_gpr_used, pc, &mut errors);
                for src in [(word & 0x1fff) as u16, ((word >> 16) & 0x1fff) as u16] {
                    if (src >> 11) & 0x3 == 0b10 {
                        record_const(src & 0x7ff, &mut stats.max_const_used);
                    } else {
                        record_gpr((src & 0xff) as u8, &mut stats.max_gpr_used, pc, &mut errors);
                    }
                }
            }
            4 => {
                let dst = ((word >> 32) & 0xff) as u8;
                record_gpr(dst, &mut stats.max_gpr_used, pc, &mut errors);
                pending_ss = true;
            }
            5 => {
                let dst = ((word >> 32) & 0xff) as u8;
                record_gpr(dst, &mut stats.max_gpr_used, pc, &mut errors);
                pending_sy = true;
            }
            6 => {
                let opc = (word >> 54) & 0x1f;
                let mode = (word >> 52) & 0x3;
                if opc == 0 && (mode == 0b10 || mode == 0b11) {
                    pending_sy = true;
                } else {
                    match opc {
                        0 | 1 | 2 | 31 => {
                            let dst = ((word >> 32) & 0xff) as u8;
                            record_gpr(dst, &mut stats.max_gpr_used, pc, &mut errors);
                            pending_sy = true;
                        }
                        3 => {
                            let addr = ((word >> 41) & 0xff) as u8;
                            let val = ((word >> 1) & 0xff) as u8;
                            record_gpr(addr, &mut stats.max_gpr_used, pc, &mut errors);
                            record_gpr(val, &mut stats.max_gpr_used, pc, &mut errors);
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }

    if !end_seen {
        errors.push("program contains no end (cat0 opc=6) instruction".to_string());
    }
    if preamble_depth != 0 {
        errors.push(format!(
            "unbalanced shps/shpe preamble markers (remaining depth {preamble_depth})"
        ));
    }

    if errors.is_empty() {
        Ok(stats)
    } else {
        Err(errors)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::alu::{cat4_encode, Cat4Op, SrcMod};
    use crate::cat01::{br, shpe, shps};
    use crate::mem_tex::fence_g_l_r_w;
    use crate::*;

    #[test]
    fn test_disasm_roundtrip_core_ops() {
        assert_eq!(disassemble_instr(nop()), "nop");
        assert_eq!(disassemble_instr(end()), "end");
        assert!(disassemble_instr(with_sy(nop())).starts_with("(sy)nop"));
        assert!(disassemble_instr(with_ss(nop())).starts_with("(ss)nop"));
        assert_eq!(disassemble_instr(fence_g_l_r_w()), "fence.g.l.r.w");

        let b = bary_f(2, 0, 0, 2, true, false);
        assert_eq!(b, 0x4730_8a02_0000_2000);
        let b_txt = disassemble_instr(b);
        assert!(b_txt.contains("bary.f") && b_txt.contains("(rpt2)") && b_txt.contains("(ei)"));

        let s = sel_b32(4, Cat3Src::Gpr(1), 0, Cat3Src::Const(2));
        assert!(disassemble_instr(s).starts_with("sel.b32"));

        let m = mad_f32(5, Cat3Src::Gpr(1), 2, Cat3Src::Gpr(3));
        assert!(disassemble_instr(m).starts_with("mad.f32"));

        let rcp = cat4_encode(Cat4Op::Rcp, 4, false, false, MultiSrc::Gpr(1), SrcMod::None);
        assert!(disassemble_instr(rcp).starts_with("rcp"));

        let cmp = cmps_u(CmpCond::Eq, 3, MultiSrc::Gpr(0), MultiSrc::Imm11(1));
        assert!(disassemble_instr(cmp).starts_with("cmps.u.eq"));

        let ld = ldg_u32(8, 0, -4, 1);
        assert!(disassemble_instr(ld).contains("ldg.u32") && disassemble_instr(ld).contains("-4"));

        let st = stg_u32(0, 2, 16, 1);
        assert!(disassemble_instr(st).contains("stg.u32") && disassemble_instr(st).contains("+ 16"));
    }

    #[test]
    fn test_validate_encoded_shaders_and_invariants() {
        let imm_prog = assemble_store_magic_imm(0x10_0000_4000, 0xA825_C0DE);
        let stats = validate_program(&imm_prog).expect("store magic imm should validate");
        assert!(stats.has_end);
        assert_eq!(stats.instr_count, 8);

        let vs = assemble_animated_triangle_vs();
        assert!(validate_program(&vs).is_ok());

        let fs = assemble_triangle_fs();
        assert!(validate_program(&fs).is_ok());

        // Balanced preamble passes; unbalanced fails.
        assert!(validate_program(&[shps(2), nop(), shpe(), end()]).is_ok());
        assert!(validate_program(&[shps(2), end()]).is_err());

        // Out-of-bounds branch fails.
        assert!(validate_program(&[br(0, false, 100), end()]).is_err());

        // Un-synced ldg and cat4 fail; synced pass.
        assert!(validate_program(&[ldg_u32(4, 0, 0, 1), end()]).is_err());
        assert!(validate_program(&[ldg_u32(4, 0, 0, 1), with_sy(nop()), end()]).is_ok());

        let rcp = cat4_encode(Cat4Op::Rcp, 4, false, false, MultiSrc::Gpr(1), SrcMod::None);
        assert!(validate_program(&[rcp, end()]).is_err());
        assert!(validate_program(&[rcp, with_ss(nop()), end()]).is_ok());
    }
}
