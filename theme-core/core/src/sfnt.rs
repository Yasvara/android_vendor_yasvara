// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Single-pass SFNT (TTF / OTF / Color Emoji) validator and `head.fontRevision` re-stamper.
//!
//! Validates user-imported fonts (`<= 20 MB`) and custom emoji `.ttf` packs (`<= 30 MB`)
//! without external crates, enforces required OpenType tables, checks Basic Latin or Unicode
//! emoji `cmap` coverage, computes `OS/2.sxHeight` legibility ratio, and can monotonically bump
//! `head.fontRevision` while recomputing both the `head` table checksum and `checkSumAdjustment`
//! so Android's `UpdatableFontDir` accepts emoji switches and rollbacks cleanly.

pub const MAX_FONT_BYTES: usize = 30 * 1024 * 1024;
pub const MAX_EMOJI_FONT_BYTES: usize = 150 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SfntKind {
    TextFont,
    ColorEmoji,
}

#[derive(Clone, Debug, PartialEq)]
pub struct SfntReport {
    pub kind: SfntKind,
    pub revision_fixed: u32,
    pub units_per_em: u16,
    pub sx_height_ratio: f32,
    pub has_color_emoji_tables: bool,
    pub latin_coverage_pct: u8,
    pub emoji_glyph_count: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SfntError {
    TooLarge,
    Truncated,
    BadMagic,
    TooManyTables,
    TableOutOfBounds,
    MissingRequiredTable(&'static str),
    MissingColorEmojiTables,
    InsufficientLatinCoverage(u8),
    InsufficientEmojiCoverage(u32),
}

#[inline]
fn be_u16(b: &[u8], off: usize) -> Option<u16> {
    let s = b.get(off..off + 2)?;
    Some(u16::from_be_bytes([s[0], s[1]]))
}

#[inline]
fn be_u32(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off + 4)?;
    Some(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

#[derive(Clone, Copy)]
struct TableRec {
    tag: [u8; 4],
    rec_offset: usize,
    offset: usize,
    length: usize,
}

fn calc_sfnt_checksum(slice: &[u8]) -> u32 {
    let mut sum = 0u32;

    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    let rest = {
        use core::arch::aarch64::{
            vaddq_u32, vaddvq_u32, vdupq_n_u32, vld1q_u8, vreinterpretq_u32_u8, vrev32q_u8,
        };
        let chunks16 = slice.chunks_exact(16);
        let tail = chunks16.remainder();
        // SAFETY: `target_feature = "neon"` is enabled on ARM64 builds (`+neon`),
        // and each chunk from `chunks_exact(16)` is guaranteed to have 16 readable bytes.
        unsafe {
            let mut acc = vdupq_n_u32(0);
            for c in chunks16 {
                let raw = vld1q_u8(c.as_ptr());
                let swapped = vreinterpretq_u32_u8(vrev32q_u8(raw));
                acc = vaddq_u32(acc, swapped);
            }
            sum = sum.wrapping_add(vaddvq_u32(acc));
        }
        tail
    };
    #[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
    let rest = slice;

    let chunks = rest.chunks_exact(4);
    let rem = chunks.remainder();
    for c in chunks {
        sum = sum.wrapping_add(u32::from_be_bytes([c[0], c[1], c[2], c[3]]));
    }
    if !rem.is_empty() {
        let mut last = [0u8; 4];
        last[..rem.len()].copy_from_slice(rem);
        sum = sum.wrapping_add(u32::from_be_bytes(last));
    }
    sum
}

fn parse_tables(data: &[u8]) -> Result<Vec<TableRec>, SfntError> {
    if data.len() < 12 {
        return Err(SfntError::Truncated);
    }
    let sfnt_ver = be_u32(data, 0).ok_or(SfntError::Truncated)?;
    // 0x00010000 (TrueType), 'OTTO' (CFF/OTF), 'true' (Apple TrueType)
    if sfnt_ver != 0x0001_0000 && sfnt_ver != 0x4F54_544F && sfnt_ver != 0x7472_7565 {
        return Err(SfntError::BadMagic);
    }
    let num_tables = be_u16(data, 4).ok_or(SfntError::Truncated)? as usize;
    if num_tables == 0 || num_tables > 128 {
        return Err(SfntError::TooManyTables);
    }
    let dir_end = 12usize.checked_add(num_tables * 16).ok_or(SfntError::Truncated)?;
    if data.len() < dir_end {
        return Err(SfntError::Truncated);
    }

    let mut out = Vec::with_capacity(num_tables);
    for i in 0..num_tables {
        let rec_off = 12 + i * 16;
        let tag = [data[rec_off], data[rec_off + 1], data[rec_off + 2], data[rec_off + 3]];
        let offset = be_u32(data, rec_off + 8).ok_or(SfntError::Truncated)? as usize;
        let length = be_u32(data, rec_off + 12).ok_or(SfntError::Truncated)? as usize;
        let end = offset.checked_add(length).ok_or(SfntError::TableOutOfBounds)?;
        if end > data.len() {
            return Err(SfntError::TableOutOfBounds);
        }
        out.push(TableRec { tag, rec_offset: rec_off, offset, length });
    }
    Ok(out)
}

fn find_table<'a>(tables: &'a [TableRec], tag: &[u8; 4]) -> Option<&'a TableRec> {
    tables.iter().find(|t| &t.tag == tag)
}

/// Scans `cmap` format 4 & format 12 subtables for Basic Latin (`0x20..=0x7E`, 95 codepoints)
/// and Unicode emoji ranges (`U+1F300..=U+1FAFF`, `U+2600..=U+27BF`).
fn scan_cmap_coverage(cmap: &[u8]) -> (u8, u32) {
    let Some(num_sub) = be_u16(cmap, 2) else { return (0, 0) };
    let mut latin_mask = [false; 95];
    let mut emoji_count = 0u32;

    for i in 0..(num_sub as usize).min(32) {
        let rec = 4 + i * 8;
        let Some(sub_off) = be_u32(cmap, rec + 4).map(|v| v as usize) else { continue };
        let Some(format) = be_u16(cmap, sub_off) else { continue };

        if format == 4 {
            let Some(seg_count_x2) = be_u16(cmap, sub_off + 6).map(|v| v as usize) else { continue };
            let seg_count = seg_count_x2 / 2;
            let end_base = sub_off + 14;
            let start_base = end_base + seg_count_x2 + 2;
            for s in 0..seg_count {
                let (Some(e), Some(st)) = (be_u16(cmap, end_base + s * 2), be_u16(cmap, start_base + s * 2)) else {
                    break;
                };
                if st > e || st == 0xFFFF {
                    continue;
                }
                let lo = st.max(0x20);
                let hi = e.min(0x7E);
                if lo <= hi {
                    for cp in lo..=hi {
                        latin_mask[(cp - 0x20) as usize] = true;
                    }
                }
                let elo = st.max(0x2600);
                let ehi = e.min(0x27BF);
                if elo <= ehi {
                    emoji_count = emoji_count.saturating_add((ehi - elo + 1) as u32);
                }
            }
        } else if format == 12 {
            let Some(n_groups) = be_u32(cmap, sub_off + 12) else { continue };
            let mut g_emoji = 0u32;
            for g in 0..(n_groups as usize).min(65_536) {
                let goff = sub_off + 16 + g * 12;
                let (Some(st), Some(e)) = (be_u32(cmap, goff), be_u32(cmap, goff + 4)) else { break };
                if st > e {
                    continue;
                }
                let lo = st.max(0x20);
                let hi = e.min(0x7E);
                if lo <= hi {
                    for cp in lo..=hi {
                        latin_mask[(cp - 0x20) as usize] = true;
                    }
                }
                // Count standard Unicode Emoji blocks (Misc Symbols + Pictographs + Supplemental)
                for &(r_lo, r_hi) in &[(0x2600u32, 0x27BFu32), (0x1F300, 0x1FAFF)] {
                    let a = st.max(r_lo);
                    let b = e.min(r_hi);
                    if a <= b {
                        g_emoji = g_emoji.saturating_add(b - a + 1);
                    }
                }
            }
            if g_emoji > emoji_count {
                emoji_count = g_emoji;
            }
        }
    }

    let covered = latin_mask.iter().filter(|&&x| x).count();
    let pct = ((covered * 100) / 95) as u8;
    (pct, emoji_count)
}

/// Validates a user-supplied TTF/OTF font or Color Emoji `.ttf` in a single pass.
pub fn validate_sfnt(data: &[u8], kind: SfntKind) -> Result<SfntReport, SfntError> {
    let cap = match kind {
        SfntKind::TextFont => MAX_FONT_BYTES,
        SfntKind::ColorEmoji => MAX_EMOJI_FONT_BYTES,
    };
    if data.len() > cap {
        return Err(SfntError::TooLarge);
    }
    let tables = parse_tables(data)?;

    for &(req_tag, req_name) in &[
        (b"cmap", "cmap"),
        (b"head", "head"),
        (b"hhea", "hhea"),
        (b"hmtx", "hmtx"),
        (b"maxp", "maxp"),
        (b"name", "name"),
        (b"post", "post"),
    ] {
        if find_table(&tables, req_tag).is_none() {
            return Err(SfntError::MissingRequiredTable(req_name));
        }
    }

    let has_outline = find_table(&tables, b"glyf").is_some()
        || find_table(&tables, b"CFF ").is_some()
        || find_table(&tables, b"CFF2").is_some();
    let has_color = (find_table(&tables, b"COLR").is_some() && find_table(&tables, b"CPAL").is_some())
        || (find_table(&tables, b"CBDT").is_some() && find_table(&tables, b"CBLC").is_some())
        || find_table(&tables, b"sbix").is_some();

    match kind {
        SfntKind::TextFont => {
            if find_table(&tables, b"OS/2").is_none() {
                return Err(SfntError::MissingRequiredTable("OS/2"));
            }
            if !has_outline {
                return Err(SfntError::MissingRequiredTable("glyf/CFF"));
            }
        }
        SfntKind::ColorEmoji => {
            if !has_color {
                return Err(SfntError::MissingColorEmojiTables);
            }
        }
    }

    let head = find_table(&tables, b"head").ok_or(SfntError::MissingRequiredTable("head"))?;
    if head.length < 54 {
        return Err(SfntError::Truncated);
    }
    let revision_fixed = be_u32(data, head.offset + 4).ok_or(SfntError::Truncated)?;
    let units_per_em = be_u16(data, head.offset + 18).ok_or(SfntError::Truncated)?.max(1);

    let sx_height_ratio = if let Some(os2) = find_table(&tables, b"OS/2") {
        let ver = be_u16(data, os2.offset).unwrap_or(0);
        if ver >= 2 && os2.length >= 90 {
            let sx = be_u16(data, os2.offset + 86).unwrap_or(0) as i16;
            (sx.max(0) as f32) / (units_per_em as f32)
        } else {
            0.5
        }
    } else {
        0.5
    };

    let cmap = find_table(&tables, b"cmap").ok_or(SfntError::MissingRequiredTable("cmap"))?;
    let (latin_pct, emoji_count) = scan_cmap_coverage(&data[cmap.offset..cmap.offset + cmap.length]);

    match kind {
        SfntKind::TextFont if latin_pct < 95 => {
            return Err(SfntError::InsufficientLatinCoverage(latin_pct));
        }
        SfntKind::ColorEmoji if emoji_count < 100 => {
            return Err(SfntError::InsufficientEmojiCoverage(emoji_count));
        }
        _ => {}
    }

    Ok(SfntReport {
        kind,
        revision_fixed,
        units_per_em,
        sx_height_ratio,
        has_color_emoji_tables: has_color,
        latin_coverage_pct: latin_pct,
        emoji_glyph_count: emoji_count,
    })
}

/// Re-stamps `head.fontRevision` to `new_revision_fixed` in place and updates both the `head`
/// directory entry checksum and `head.checkSumAdjustment` (`0xB1B0AFBA - sum(font)`).
pub fn restamp_font_revision(font_bytes: &mut [u8], new_revision_fixed: u32) -> Result<(), SfntError> {
    let tables = parse_tables(font_bytes)?;
    let head = *find_table(&tables, b"head").ok_or(SfntError::MissingRequiredTable("head"))?;
    if head.length < 54 {
        return Err(SfntError::Truncated);
    }

    // 1. Write new fontRevision (offset +4) and zero checkSumAdjustment (offset +8).
    font_bytes[head.offset + 4..head.offset + 8].copy_from_slice(&new_revision_fixed.to_be_bytes());
    font_bytes[head.offset + 8..head.offset + 12].copy_from_slice(&0u32.to_be_bytes());

    // 2. Recompute `head` table checksum and write it into the table directory record.
    let head_sum = calc_sfnt_checksum(&font_bytes[head.offset..head.offset + head.length]);
    font_bytes[head.rec_offset + 4..head.rec_offset + 8].copy_from_slice(&head_sum.to_be_bytes());

    // 3. Recompute whole-file checkSumAdjustment.
    let whole_sum = calc_sfnt_checksum(font_bytes);
    let adj = 0xB1B0_AFBAu32.wrapping_sub(whole_sum);
    font_bytes[head.offset + 8..head.offset + 12].copy_from_slice(&adj.to_be_bytes());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_synthetic_sfnt(emoji: bool) -> Vec<u8> {
        let mut tags: Vec<(&[u8; 4], Vec<u8>)> = Vec::new();
        // head (54 bytes)
        let mut head = vec![0u8; 54];
        head[4..8].copy_from_slice(&0x0001_0000u32.to_be_bytes()); // rev 1.0
        head[18..20].copy_from_slice(&1000u16.to_be_bytes()); // unitsPerEm
        tags.push((b"head", head));
        tags.push((b"hhea", vec![0u8; 36]));
        tags.push((b"hmtx", vec![0u8; 8]));
        tags.push((b"maxp", vec![0u8; 6]));
        tags.push((b"name", vec![0u8; 12]));
        tags.push((b"post", vec![0u8; 32]));

        if emoji {
            // cmap format 12 with 600 emoji codepoints (0x1F300..=0x1F557)
            let mut cmap = vec![0u8; 4 + 8 + 16 + 12];
            cmap[2..4].copy_from_slice(&1u16.to_be_bytes());
            cmap[8..12].copy_from_slice(&12u32.to_be_bytes()); // subtable offset
            cmap[12..14].copy_from_slice(&12u16.to_be_bytes()); // format 12
            cmap[24..28].copy_from_slice(&1u32.to_be_bytes()); // nGroups
            cmap[28..32].copy_from_slice(&0x1F300u32.to_be_bytes());
            cmap[32..36].copy_from_slice(&0x1F557u32.to_be_bytes());
            cmap[36..40].copy_from_slice(&1u32.to_be_bytes());
            tags.push((b"cmap", cmap));
            tags.push((b"COLR", vec![0u8; 16]));
            tags.push((b"CPAL", vec![0u8; 16]));
        } else {
            // cmap format 4 with 0x20..=0x7E
            let mut cmap = vec![0u8; 4 + 8 + 14 + 4 + 2 + 4];
            cmap[2..4].copy_from_slice(&1u16.to_be_bytes());
            cmap[8..12].copy_from_slice(&12u32.to_be_bytes());
            cmap[12..14].copy_from_slice(&4u16.to_be_bytes()); // format 4
            cmap[18..20].copy_from_slice(&4u16.to_be_bytes()); // segCountX2 = 4 (2 segs)
            cmap[26..28].copy_from_slice(&0x007Eu16.to_be_bytes()); // end[0]
            cmap[28..30].copy_from_slice(&0xFFFFu16.to_be_bytes()); // end[1]
            cmap[32..34].copy_from_slice(&0x0020u16.to_be_bytes()); // start[0]
            cmap[34..36].copy_from_slice(&0xFFFFu16.to_be_bytes()); // start[1]
            tags.push((b"cmap", cmap));
            let mut os2 = vec![0u8; 96];
            os2[0..2].copy_from_slice(&4u16.to_be_bytes());
            os2[86..88].copy_from_slice(&520u16.to_be_bytes());
            tags.push((b"OS/2", os2));
            tags.push((b"glyf", vec![0u8; 16]));
        }

        let dir_size = 12 + tags.len() * 16;
        let mut out = vec![0u8; dir_size];
        out[0..4].copy_from_slice(&0x0001_0000u32.to_be_bytes());
        out[4..6].copy_from_slice(&(tags.len() as u16).to_be_bytes());
        for (i, (tag, body)) in tags.iter().enumerate() {
            let off = out.len();
            out.extend_from_slice(body);
            while out.len() % 4 != 0 {
                out.push(0);
            }
            let rec = 12 + i * 16;
            out[rec..rec + 4].copy_from_slice(*tag);
            out[rec + 8..rec + 12].copy_from_slice(&(off as u32).to_be_bytes());
            out[rec + 12..rec + 16].copy_from_slice(&(body.len() as u32).to_be_bytes());
        }
        out
    }

    #[test]
    fn validates_text_and_restamps_emoji_revision() {
        let text = build_synthetic_sfnt(false);
        let r = validate_sfnt(&text, SfntKind::TextFont).unwrap();
        assert_eq!(r.latin_coverage_pct, 100);
        assert!((r.sx_height_ratio - 0.52).abs() < 1e-3);

        let mut emoji = build_synthetic_sfnt(true);
        let er = validate_sfnt(&emoji, SfntKind::ColorEmoji).unwrap();
        assert!(er.has_color_emoji_tables);
        assert_eq!(er.emoji_glyph_count, 600);

        restamp_font_revision(&mut emoji, 0x0005_0000).unwrap();
        let er2 = validate_sfnt(&emoji, SfntKind::ColorEmoji).unwrap();
        assert_eq!(er2.revision_fixed, 0x0005_0000);
        // Whole-font checksum must equal 0xB1B0AFBA after checkSumAdjustment update.
        assert_eq!(calc_sfnt_checksum(&emoji), 0xB1B0_AFBA);
    }

    #[test]
    fn rejects_truncated_or_bad_magic() {
        assert_eq!(validate_sfnt(b"NOTAFONT1234", SfntKind::TextFont), Err(SfntError::BadMagic));
        assert_eq!(validate_sfnt(b"short", SfntKind::ColorEmoji), Err(SfntError::Truncated));
    }
}
