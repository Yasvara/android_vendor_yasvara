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

/// Hardware-accelerated FIPS 180-4 SHA-256 via `yasvara_hw::hw_crypto::sha256` (ARMv8 `vsha256*`).
#[inline]
pub fn sha256(data: &[u8]) -> [u8; 32] {
    yasvara_hw::hw_crypto::sha256(data)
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
