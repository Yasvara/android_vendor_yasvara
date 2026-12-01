// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Single-pass ZIP central-directory & SHA-256 validator for `.ytheme` v2 packs.
//! Zero external crates: pure Rust SHA-256 + safe ZIP directory scanner (no traversal, no symlinks).

pub const MAX_YTHEME_BYTES: usize = 35 * 1024 * 1024;
pub const MAX_YTHEME_ENTRIES: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ZipError {
    TooLarge,
    MissingEocd,
    TooManyEntries,
    BadCentralDir,
    UnsafePath,
    SymlinkForbidden,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ZipEntryMeta {
    pub name: String,
    pub compression_method: u16,
    pub compressed_size: u32,
    pub uncompressed_size: u32,
    pub local_header_offset: u32,
}

#[inline]
fn le_u16(b: &[u8], off: usize) -> Option<u16> {
    let s = b.get(off..off + 2)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

#[inline]
fn le_u32(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off + 4)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

/// Validates a path inside any untrusted archive: rejects absolute paths, `..`, backslashes, NUL.
pub fn is_safe_archive_path(name: &str) -> bool {
    if name.is_empty() || name.starts_with('/') || name.contains('\\') || name.contains('\0') {
        return false;
    }
    for seg in name.split('/') {
        if seg == ".." {
            return false;
        }
    }
    true
}

/// Scans a ZIP archive's Central Directory without decompressing, enforcing safety & size bounds.
pub fn scan_zip_entries(
    data: &[u8],
    max_bytes: usize,
    max_entries: usize,
) -> Result<Vec<ZipEntryMeta>, ZipError> {
    if data.len() > max_bytes {
        return Err(ZipError::TooLarge);
    }
    if data.len() < 22 {
        return Err(ZipError::MissingEocd);
    }
    // Locate EOCD signature `PK\x05\x06` within the last 65557 bytes.
    let search_start = data.len().saturating_sub(65_557);
    let mut eocd = None;
    for i in (search_start..=data.len() - 22).rev() {
        if &data[i..i + 4] == b"PK\x05\x06" {
            eocd = Some(i);
            break;
        }
    }
    let eocd_off = eocd.ok_or(ZipError::MissingEocd)?;
    let entry_count = le_u16(data, eocd_off + 10).ok_or(ZipError::MissingEocd)? as usize;
    if entry_count > max_entries {
        return Err(ZipError::TooManyEntries);
    }
    let cd_size = le_u32(data, eocd_off + 12).ok_or(ZipError::BadCentralDir)? as usize;
    let cd_off = le_u32(data, eocd_off + 16).ok_or(ZipError::BadCentralDir)? as usize;
    let cd_end = cd_off.checked_add(cd_size).ok_or(ZipError::BadCentralDir)?;
    if cd_end > eocd_off {
        return Err(ZipError::BadCentralDir);
    }

    let mut out = Vec::with_capacity(entry_count);
    let mut pos = cd_off;
    for _ in 0..entry_count {
        if pos + 46 > cd_end || &data[pos..pos + 4] != b"PK\x01\x02" {
            return Err(ZipError::BadCentralDir);
        }
        let compression = le_u16(data, pos + 10).ok_or(ZipError::BadCentralDir)?;
        let comp_size = le_u32(data, pos + 20).ok_or(ZipError::BadCentralDir)?;
        let uncomp_size = le_u32(data, pos + 24).ok_or(ZipError::BadCentralDir)?;
        let name_len = le_u16(data, pos + 28).ok_or(ZipError::BadCentralDir)? as usize;
        let extra_len = le_u16(data, pos + 30).ok_or(ZipError::BadCentralDir)? as usize;
        let comment_len = le_u16(data, pos + 32).ok_or(ZipError::BadCentralDir)? as usize;
        let ext_attr = le_u32(data, pos + 38).ok_or(ZipError::BadCentralDir)?;
        let local_off = le_u32(data, pos + 42).ok_or(ZipError::BadCentralDir)?;

        // Reject Unix symlinks (`S_IFLNK = 0o120000` in upper 16 bits of external attributes).
        let unix_mode = (ext_attr >> 16) & 0xF000;
        if unix_mode == 0xA000 {
            return Err(ZipError::SymlinkForbidden);
        }

        let name_end = pos + 46 + name_len;
        let next_pos = name_end + extra_len + comment_len;
        if next_pos > cd_end {
            return Err(ZipError::BadCentralDir);
        }
        let name = core::str::from_utf8(&data[pos + 46..name_end]).map_err(|_| ZipError::UnsafePath)?;
        if !is_safe_archive_path(name) {
            return Err(ZipError::UnsafePath);
        }
        out.push(ZipEntryMeta {
            name: name.to_string(),
            compression_method: compression,
            compressed_size: comp_size,
            uncompressed_size: uncomp_size,
            local_header_offset: local_off,
        });
        pos = next_pos;
    }
    Ok(out)
}

/// Pure Rust FIPS 180-4 SHA-256 (zero external crates).
pub fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];

    let compress = |block: &[u8; 64], h: &mut [u32; 8]| {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([block[i * 4], block[i * 4 + 1], block[i * 4 + 2], block[i * 4 + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = *h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    };

    let chunks = data.chunks_exact(64);
    let rem = chunks.remainder();
    for ch in chunks {
        compress(ch.try_into().unwrap(), &mut h);
    }
    let mut tail = [0u8; 128];
    tail[..rem.len()].copy_from_slice(rem);
    tail[rem.len()] = 0x80;
    let total_bits = (data.len() as u64) * 8;
    let pad_blocks = if rem.len() < 56 { 1 } else { 2 };
    let len_off = pad_blocks * 64 - 8;
    tail[len_off..len_off + 8].copy_from_slice(&total_bits.to_be_bytes());
    compress(tail[0..64].try_into().unwrap(), &mut h);
    if pad_blocks == 2 {
        compress(tail[64..128].try_into().unwrap(), &mut h);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_known_vector() {
        let digest = sha256(b"abc");
        let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }

    #[test]
    fn rejects_traversal_paths() {
        assert!(!is_safe_archive_path("../evil.so"));
        assert!(!is_safe_archive_path("/etc/passwd"));
        assert!(!is_safe_archive_path("a/../../b"));
        assert!(is_safe_archive_path("manifest.json"));
        assert!(is_safe_archive_path("fonts/Custom.ttf"));
    }
}
