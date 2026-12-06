// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Jejak `JJK1` columnar Structure-of-Arrays (SoA) binary session codec.
//!
//! Uses Delta-of-Delta ZigZag LEB128 for timestamps (~1 B/frame at steady 120 fps) and ARMv8/v9
//! hardware Castagnoli CRC32C trailer checksum. Zero external dependencies.

use pantau_tap::wire::{BlurRec, FrameRec};

use super::{crc32c, decode_dod_i64, decode_varint, encode_dod_i64, encode_varint, zigzag_decode, zigzag_encode};

pub const JJK1_MAGIC: [u8; 4] = *b"JJK1";
pub const JJK1_VERSION: u16 = 1;

/// Decoded header summary of a `JJK1` session blob.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Jjk1Header {
    pub version: u16,
    pub frame_count: u32,
    pub blur_count: u32,
    pub start_ns: i64,
    pub end_ns: i64,
    pub target_uid: u32,
}

fn push_varint(v: u64, dst: &mut Vec<u8>) {
    let mut tmp = [0u8; 10];
    let n = encode_varint(v, &mut tmp);
    dst.extend_from_slice(&tmp[..n]);
}

/// Encodes `frames` and `blurs` into a self-verifying `JJK1` binary blob (CRC32C trailer).
pub fn encode_jjk1(
    target_uid: u32,
    start_ns: i64,
    end_ns: i64,
    frames: &[FrameRec],
    blurs: &[BlurRec],
    out: &mut Vec<u8>,
) {
    out.clear();
    out.extend_from_slice(&JJK1_MAGIC);
    out.extend_from_slice(&JJK1_VERSION.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // flags
    out.extend_from_slice(&(frames.len() as u32).to_le_bytes());
    out.extend_from_slice(&(blurs.len() as u32).to_le_bytes());
    out.extend_from_slice(&start_ns.to_le_bytes());
    out.extend_from_slice(&end_ns.to_le_bytes());
    out.extend_from_slice(&target_uid.to_le_bytes());

    if !frames.is_empty() {
        // Column 0: present_ns (DoD ZigZag varint)
        let ts: Vec<i64> = frames.iter().map(|f| f.present_ns).collect();
        let mut ts_buf = vec![0u8; ts.len() * 10 + 16];
        let used = encode_dod_i64(&ts, &mut ts_buf).unwrap_or(0);
        push_varint(used as u64, out);
        out.extend_from_slice(&ts_buf[..used]);

        // Column 1..N: compact per-frame fields
        for f in frames {
            push_varint(f.uid as u64, out);
            push_varint(zigzag_encode(f.layer_id as i64), out);
            push_varint(zigzag_encode(f.act_start_us as i64), out);
            push_varint(zigzag_encode(f.act_queue_us as i64), out);
            push_varint(zigzag_encode(f.act_end_us as i64), out);
            push_varint(zigzag_encode(f.sf_start_us as i64), out);
            push_varint(zigzag_encode(f.sf_end_us as i64), out);
            push_varint(zigzag_encode(f.sf_gpu_us as i64), out);
            push_varint(f.jank_legacy as u64, out);
            push_varint(f.display_jank as u64, out);
            push_varint(f.refresh_hz as u64, out);
            out.push(f.flags);
        }
    }

    if !blurs.is_empty() {
        let ts: Vec<i64> = blurs.iter().map(|b| b.present_ns).collect();
        let mut ts_buf = vec![0u8; ts.len() * 10 + 16];
        let used = encode_dod_i64(&ts, &mut ts_buf).unwrap_or(0);
        push_varint(used as u64, out);
        out.extend_from_slice(&ts_buf[..used]);
        for b in blurs {
            push_varint(b.re_cpu_us as u64, out);
            push_varint(b.re_gpu_us as u64, out);
            push_varint(b.blur_pass_gpu_us as u64, out);
            push_varint(zigzag_encode(b.invalidator_layer_id as i64), out);
            push_varint(b.max_radius as u64, out);
            out.push(b.blur_layers);
            out.push(b.cache_hit);
            out.push(b.hwc_device_layers);
            out.push(b.client_layers);
            out.push(b.sf_gpu_missed);
        }
    }

    let crc = crc32c(0, out);
    out.extend_from_slice(&crc.to_le_bytes());
}

/// Verifies CRC32C and decodes a `JJK1` blob back into header + frame/blur vectors.
pub fn decode_jjk1(src: &[u8]) -> Option<(Jjk1Header, Vec<FrameRec>, Vec<BlurRec>)> {
    if src.len() < 40 {
        return None;
    }
    let body_len = src.len() - 4;
    let stored_crc = u32::from_le_bytes(src[body_len..].try_into().ok()?);
    if crc32c(0, &src[..body_len]) != stored_crc {
        return None;
    }
    let b = &src[..body_len];
    if b[0..4] != JJK1_MAGIC {
        return None;
    }
    let version = u16::from_le_bytes([b[4], b[5]]);
    if version != JJK1_VERSION {
        return None;
    }
    let frame_count = u32::from_le_bytes(b[8..12].try_into().ok()?);
    let blur_count = u32::from_le_bytes(b[12..16].try_into().ok()?);
    let start_ns = i64::from_le_bytes(b[16..24].try_into().ok()?);
    let end_ns = i64::from_le_bytes(b[24..32].try_into().ok()?);
    let target_uid = u32::from_le_bytes(b[32..36].try_into().ok()?);

    let mut pos = 36usize;
    let take_u = |p: &mut usize| -> Option<u64> {
        let (v, used) = decode_varint(&b[*p..])?;
        *p += used;
        Some(v)
    };

    let mut frames = Vec::with_capacity(frame_count as usize);
    if frame_count > 0 {
        let ts_len = take_u(&mut pos)? as usize;
        if pos + ts_len > b.len() {
            return None;
        }
        let mut ts = vec![0i64; frame_count as usize];
        decode_dod_i64(&b[pos..pos + ts_len], &mut ts)?;
        pos += ts_len;
        for &t in &ts {
            let mut f = FrameRec::default();
            f.present_ns = t;
            f.uid = take_u(&mut pos)? as u32;
            f.layer_id = zigzag_decode(take_u(&mut pos)?) as i32;
            f.act_start_us = zigzag_decode(take_u(&mut pos)?) as i32;
            f.act_queue_us = zigzag_decode(take_u(&mut pos)?) as i32;
            f.act_end_us = zigzag_decode(take_u(&mut pos)?) as i32;
            f.sf_start_us = zigzag_decode(take_u(&mut pos)?) as i32;
            f.sf_end_us = zigzag_decode(take_u(&mut pos)?) as i32;
            f.sf_gpu_us = zigzag_decode(take_u(&mut pos)?) as i32;
            f.jank_legacy = take_u(&mut pos)? as u16;
            f.display_jank = take_u(&mut pos)? as u16;
            f.refresh_hz = take_u(&mut pos)? as u16;
            if pos >= b.len() {
                return None;
            }
            f.flags = b[pos];
            pos += 1;
            frames.push(f);
        }
    }

    let mut blurs = Vec::with_capacity(blur_count as usize);
    if blur_count > 0 {
        let ts_len = take_u(&mut pos)? as usize;
        if pos + ts_len > b.len() {
            return None;
        }
        let mut ts = vec![0i64; blur_count as usize];
        decode_dod_i64(&b[pos..pos + ts_len], &mut ts)?;
        pos += ts_len;
        for &t in &ts {
            let mut r = BlurRec::default();
            r.present_ns = t;
            r.re_cpu_us = take_u(&mut pos)? as u32;
            r.re_gpu_us = take_u(&mut pos)? as u32;
            r.blur_pass_gpu_us = take_u(&mut pos)? as u32;
            r.invalidator_layer_id = zigzag_decode(take_u(&mut pos)?) as i32;
            r.max_radius = take_u(&mut pos)? as u16;
            if pos + 5 > b.len() {
                return None;
            }
            r.blur_layers = b[pos];
            r.cache_hit = b[pos + 1];
            r.hwc_device_layers = b[pos + 2];
            r.client_layers = b[pos + 3];
            r.sf_gpu_missed = b[pos + 4];
            pos += 5;
            blurs.push(r);
        }
    }

    Some((
        Jjk1Header {
            version,
            frame_count,
            blur_count,
            start_ns,
            end_ns,
            target_uid,
        },
        frames,
        blurs,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jjk1_roundtrip_and_crc_rejects_corruption() {
        let mut frames = Vec::new();
        for i in 0..60i64 {
            let mut f = FrameRec::default();
            f.present_ns = 1_000_000_000 + i * 8_333_333;
            f.uid = 10128;
            f.layer_id = 82;
            f.sf_start_us = -3200;
            f.sf_end_us = -1100;
            f.refresh_hz = 120;
            f.flags = if i % 10 == 0 { 1 } else { 0 };
            frames.push(f);
        }
        let mut blurs = Vec::new();
        let mut b = BlurRec::default();
        b.present_ns = 1_050_000_000;
        b.re_cpu_us = 1420;
        b.max_radius = 120;
        b.blur_layers = 1;
        b.cache_hit = 1;
        b.invalidator_layer_id = 78;
        blurs.push(b);

        let mut blob = Vec::new();
        encode_jjk1(10128, 1_000_000_000, 1_500_000_000, &frames, &blurs, &mut blob);
        let (hdr, df, db) = decode_jjk1(&blob).expect("decode_jjk1");
        assert_eq!(hdr.frame_count, 60);
        assert_eq!(hdr.blur_count, 1);
        assert_eq!(df.len(), 60);
        assert_eq!(df[10].flags, 1);
        assert_eq!(df[59].present_ns, frames[59].present_ns);
        assert_eq!(db[0].re_cpu_us, 1420);
        assert_eq!(db[0].invalidator_layer_id, 78);

        // Flip 1 bit -> CRC32C must reject.
        blob[10] ^= 0x01;
        assert!(decode_jjk1(&blob).is_none());
    }
}
