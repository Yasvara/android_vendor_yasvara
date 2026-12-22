// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Baseline ARMv8-A NEON (strictly 0 SVE/SVE2) Annex-B start-code scanner and
//! Emulation Prevention Byte (EPB `00 00 03`) stripper for H.264 bitstreams.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NalSpan {
    /// Byte offset of the first NAL payload byte (immediately after 00 00 01 or 00 00 00 01).
    pub start: usize,
    /// Exclusive end byte offset (before the next start code or end of buffer).
    pub end: usize,
    /// NAL unit type (`nal_header & 0x1F`).
    pub nal_type: u8,
}

/// Scalar fallback: find next `00 00 01` or `00 00 00 01` starting at or after `from`.
/// Returns `Some((sc_pos, sc_len))` where `sc_len` is 3 or 4.
#[inline]
pub fn find_start_code_scalar(data: &[u8], from: usize) -> Option<(usize, usize)> {
    let n = data.len();
    if from + 3 > n {
        return None;
    }
    let mut i = from;
    while i + 2 < n {
        if data[i] == 0 && data[i + 1] == 0 {
            if data[i + 2] == 1 {
                return Some((i, 3));
            }
            if data[i + 2] == 0 && i + 3 < n && data[i + 3] == 1 {
                return Some((i, 4));
            }
        }
        i += 1;
    }
    None
}

/// Baseline ARMv8-A NEON accelerated start-code finder (`00 00 01` / `00 00 00 01`).
/// Scans 16 bytes/iteration for `0x01` lanes via `vceqq_u8` and verifies preceding zeros.
#[cfg(target_arch = "aarch64")]
pub fn find_start_code(data: &[u8], from: usize) -> Option<(usize, usize)> {
    use core::arch::aarch64::*;
    let n = data.len();
    if from + 3 > n {
        return None;
    }
    // Check first 2 bytes at `from` via scalar so `pos >= 2` is guaranteed in NEON loop.
    let mut pos = from + 2;
    let one = unsafe { vdupq_n_u8(1) };

    while pos + 16 <= n {
        let mask_u64 = unsafe {
            let chunk = vld1q_u8(data.as_ptr().add(pos));
            let eq1 = vceqq_u8(chunk, one);
            // Narrow 16x u8 (0xFF or 0x00) -> 8x u8 nibble-packed via vshrn_n_u16 on u16 view.
            let eq16 = vreinterpretq_u16_u8(eq1);
            let nibbles = vshrn_n_u16(eq16, 4);
            vget_lane_u64(vreinterpret_u64_u8(nibbles), 0)
        };
        if mask_u64 != 0 {
            let mut m = mask_u64;
            while m != 0 {
                let tz = m.trailing_zeros() as usize;
                let lane = tz >> 2;
                let idx = pos + lane;
                if data[idx] == 1 && data[idx - 1] == 0 && data[idx - 2] == 0 {
                    if idx >= from + 3 && data[idx - 3] == 0 {
                        return Some((idx - 3, 4));
                    }
                    return Some((idx - 2, 3));
                }
                m &= !(0xFu64 << (lane * 4));
            }
        }
        pos += 16;
    }
    // Tail check from max(from, pos - 2)
    find_start_code_scalar(data, pos.saturating_sub(2).max(from))
}

#[cfg(not(target_arch = "aarch64"))]
#[inline]
pub fn find_start_code(data: &[u8], from: usize) -> Option<(usize, usize)> {
    find_start_code_scalar(data, from)
}

/// Split an Annex-B bitstream into `NalSpan`s.
pub fn scan_annexb_nals(data: &[u8]) -> Vec<NalSpan> {
    let mut out = Vec::new();
    let mut cur = match find_start_code(data, 0) {
        Some((pos, len)) => pos + len,
        None => return out,
    };
    while cur < data.len() {
        let next = find_start_code(data, cur);
        let mut end = match next {
            Some((pos, _)) => pos,
            None => data.len(),
        };
        // Trim trailing zero padding bytes before the next start code.
        while end > cur && data[end - 1] == 0 {
            end -= 1;
        }
        if cur < end {
            let nal_type = data[cur] & 0x1F;
            out.push(NalSpan { start: cur, end, nal_type });
        }
        cur = match next {
            Some((pos, len)) => pos + len,
            None => break,
        };
    }
    out
}

/// Scalar EBSP -> RBSP (removes `0x03` in `00 00 03` sequences).
pub fn strip_epb_scalar(ebsp: &[u8], out: &mut Vec<u8>) {
    out.clear();
    out.reserve(ebsp.len());
    let mut zeros = 0u32;
    for &b in ebsp {
        if zeros >= 2 && b == 0x03 {
            zeros = 0;
            continue;
        }
        out.push(b);
        if b == 0 {
            zeros = zeros.saturating_add(1);
        } else {
            zeros = 0;
        }
    }
}

/// NEON-accelerated EBSP -> RBSP stripper (baseline ARMv8-A NEON, 0 SVE).
/// Fast-copies 16-byte chunks that contain no `0x03` byte, falling back to exact
/// byte-state handling only on chunks that contain `0x03`.
#[cfg(target_arch = "aarch64")]
pub fn strip_epb(ebsp: &[u8], out: &mut Vec<u8>) {
    use core::arch::aarch64::*;
    out.clear();
    out.reserve(ebsp.len());
    let n = ebsp.len();
    let mut i = 0usize;
    let mut zeros = 0u32;
    let three = unsafe { vdupq_n_u8(3) };

    while i + 16 <= n {
        let has_three = unsafe {
            let chunk = vld1q_u8(ebsp.as_ptr().add(i));
            let eq3 = vceqq_u8(chunk, three);
            vmaxvq_u8(eq3) != 0
        };
        if !has_three {
            let slice = &ebsp[i..i + 16];
            out.extend_from_slice(slice);
            // Recompute trailing zero count from the last 2 bytes of this chunk.
            zeros = if slice[15] == 0 {
                if slice[14] == 0 { 2 } else { 1 }
            } else {
                0
            };
            i += 16;
            continue;
        }
        for &b in &ebsp[i..i + 16] {
            if zeros >= 2 && b == 0x03 {
                zeros = 0;
                continue;
            }
            out.push(b);
            if b == 0 {
                zeros = zeros.saturating_add(1);
            } else {
                zeros = 0;
            }
        }
        i += 16;
    }
    for &b in &ebsp[i..n] {
        if zeros >= 2 && b == 0x03 {
            zeros = 0;
            continue;
        }
        out.push(b);
        if b == 0 {
            zeros = zeros.saturating_add(1);
        } else {
            zeros = 0;
        }
    }
}

#[cfg(not(target_arch = "aarch64"))]
#[inline]
pub fn strip_epb(ebsp: &[u8], out: &mut Vec<u8>) {
    strip_epb_scalar(ebsp, out);
}

/// Convert length-prefixed AVCC (4-byte big-endian NAL lengths) or avcC config record
/// into Annex-B (`00 00 00 01` prefixed). If the input already starts with an Annex-B
/// start code, copies it directly.
pub fn normalize_to_annexb(input: &[u8], out: &mut Vec<u8>) {
    out.clear();
    if input.is_empty() {
        return;
    }
    // Already Annex-B?
    if (input.len() >= 3 && input[0] == 0 && input[1] == 0 && input[2] == 1)
        || (input.len() >= 4 && input[0] == 0 && input[1] == 0 && input[2] == 0 && input[3] == 1)
    {
        out.extend_from_slice(input);
        return;
    }
    // Try AVCDecoderConfigurationRecord (version == 1, length >= 7, (input[4] & 0xFC) == 0xFC)
    if input.len() >= 7 && input[0] == 1 && (input[4] & 0xFC) == 0xFC && (input[5] & 0xE0) == 0xE0 {
        let mut pos = 5usize;
        let num_sps = (input[pos] & 0x1F) as usize;
        pos += 1;
        let mut ok = true;
        let mut tmp = Vec::with_capacity(input.len() + 16);
        for _ in 0..num_sps {
            if pos + 2 > input.len() {
                ok = false;
                break;
            }
            let len = u16::from_be_bytes([input[pos], input[pos + 1]]) as usize;
            pos += 2;
            if pos + len > input.len() {
                ok = false;
                break;
            }
            tmp.extend_from_slice(&[0, 0, 0, 1]);
            tmp.extend_from_slice(&input[pos..pos + len]);
            pos += len;
        }
        if ok && pos < input.len() {
            let num_pps = input[pos] as usize;
            pos += 1;
            for _ in 0..num_pps {
                if pos + 2 > input.len() {
                    ok = false;
                    break;
                }
                let len = u16::from_be_bytes([input[pos], input[pos + 1]]) as usize;
                pos += 2;
                if pos + len > input.len() {
                    ok = false;
                    break;
                }
                tmp.extend_from_slice(&[0, 0, 0, 1]);
                tmp.extend_from_slice(&input[pos..pos + len]);
                pos += len;
            }
        }
        if ok && !tmp.is_empty() {
            *out = tmp;
            return;
        }
    }
    // Try 4-byte length-prefixed AVCC sample
    let mut pos = 0usize;
    let mut valid_avcc = false;
    let mut tmp = Vec::with_capacity(input.len() + 16);
    while pos + 4 <= input.len() {
        let nal_len =
            u32::from_be_bytes([input[pos], input[pos + 1], input[pos + 2], input[pos + 3]])
                as usize;
        pos += 4;
        if nal_len == 0 || pos + nal_len > input.len() {
            valid_avcc = false;
            break;
        }
        tmp.extend_from_slice(&[0, 0, 0, 1]);
        tmp.extend_from_slice(&input[pos..pos + nal_len]);
        pos += nal_len;
        valid_avcc = true;
    }
    if valid_avcc && pos == input.len() {
        *out = tmp;
        return;
    }
    // Fallback: prepend single start code
    out.reserve(input.len() + 4);
    out.extend_from_slice(&[0, 0, 0, 1]);
    out.extend_from_slice(input);
}
