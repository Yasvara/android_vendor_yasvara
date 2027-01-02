// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Filesystem path normalization and prefix sandbox for `apps_std` reverse-RPC.
//!
//! Restricts Hexagon DSP file & directory requests (`fopen`, `opendir`, `stat`,
//! `mkdir`, `rmdir`, `frename`, `fremove`) to verified vendor DSP, RFSA, ACDB,
//! and sensor registry directories while blocking `..` traversal and NUL injection.

use alloc::vec::Vec;

use crate::error::{AEE_EBADPARM, AEE_EPRIVLEVEL};

/// Maximum permitted path length (matches Linux `PATH_MAX`).
pub const MAX_SANDBOX_PATH: usize = 4096;

/// Stock SM8735 `ADSP_LIBRARY_PATH` default search fallback.
pub const DEFAULT_ADSP_LIBRARY_PATH: &[u8] =
    b";/odm/lib/rfsa/adsp;/vendor/lib/rfsa/adsp;/system/lib/rfsa/adsp;/system/vendor/lib/rfsa/adsp;/dsp;/vendor/lib64/rfs/dsp;/vendor/lib/rfsa/dsp;/vendor/dsp;";

/// Stock SM8735 `ADSP_AVS_CFG_PATH` default (verified in `/vendor/lib64/libadsprpc.so`).
pub const DEFAULT_ADSP_AVS_CFG_PATH: &[u8] = b";/vendor/etc/acdbdata/;";

/// Allowed canonical directory prefixes for DSP reverse-RPC filesystem ops.
pub const ALLOWED_ROOTS: &[&[u8]] = &[
    b"/vendor/dsp",
    b"/dsp",
    b"/mnt/vendor/dsp",
    b"/vendor/lib/rfsa",
    b"/vendor/lib64/rfs",
    b"/vendor/lib64/camera",
    b"/system/lib/rfsa",
    b"/system/vendor/lib/rfsa",
    b"/odm/lib/rfsa",
    b"/odm/dsp",
    b"/odm/etc/sensors",
    b"/odm/etc/audio",
    b"/vendor/etc/acdbdata",
    b"/vendor/etc/sensors",
    b"/vendor/etc/audio",
    b"/vendor/etc/camera",
    b"/mnt/vendor/persist/sensors",
    b"/mnt/vendor/persist/audio",
    b"/persist/sensors",
    b"/data/vendor/sensors",
    b"/data/vendor/fastrpc",
    b"/data/vendor/audio",
];

/// Domain-specific DSP subdirectory component (`adsp` / `mdsp` / `sdsp` / `cdsp`)
/// probed under each `ADSP_LIBRARY_PATH` search directory, matching stock `apps_std_imp.c`.
#[inline]
pub const fn domain_subdir_name(domain: i32) -> &'static [u8] {
    match domain & 3 {
        0 => b"adsp",
        1 => b"mdsp",
        2 => b"sdsp",
        _ => b"cdsp",
    }
}

#[cfg(test)]
static TEST_EXTRA_ROOT: crate::sys::Mutex<Vec<u8>> = crate::sys::Mutex::new(Vec::new());

#[cfg(test)]
pub fn set_test_sandbox_root(root: &[u8]) {
    let mut guard = TEST_EXTRA_ROOT.lock();
    guard.clear();
    guard.extend_from_slice(root);
}

#[cfg(test)]
pub fn clear_test_sandbox_root() {
    TEST_EXTRA_ROOT.lock().clear();
}

/// Normalize an absolute path into a canonical NUL-terminated `Vec<u8>`
/// while rejecting empty paths, relative paths, embedded NULs, and any `..` segment.
pub fn normalize_abs_path(raw: &[u8]) -> Result<Vec<u8>, i32> {
    if raw.is_empty() || raw.len() >= MAX_SANDBOX_PATH {
        return Err(AEE_EBADPARM);
    }
    if raw[0] != b'/' {
        return Err(AEE_EPRIVLEVEL);
    }
    if raw.contains(&0) {
        return Err(AEE_EBADPARM);
    }

    let mut out = Vec::with_capacity(raw.len() + 1);
    let mut i = 0usize;
    let n = raw.len();

    while i < n {
        while i < n && raw[i] == b'/' {
            i += 1;
        }
        if i >= n {
            break;
        }
        let start = i;
        while i < n && raw[i] != b'/' {
            i += 1;
        }
        let seg = &raw[start..i];
        if seg == b"." {
            continue;
        }
        if seg == b".." {
            // Strictly reject all parent traversals to prevent symlink-based escapes.
            return Err(AEE_EPRIVLEVEL);
        }
        out.push(b'/');
        out.extend_from_slice(seg);
    }

    if out.is_empty() {
        out.push(b'/');
    }
    if out.len() >= MAX_SANDBOX_PATH {
        return Err(AEE_EBADPARM);
    }
    out.push(0);
    Ok(out)
}

#[inline]
fn matches_prefix(canonical_no_nul: &[u8], prefix: &[u8]) -> bool {
    if prefix.is_empty() || canonical_no_nul.len() < prefix.len() {
        return false;
    }
    if &canonical_no_nul[..prefix.len()] != prefix {
        return false;
    }
    canonical_no_nul.len() == prefix.len() || canonical_no_nul[prefix.len()] == b'/'
}

/// Validate and canonicalize `raw` against `ALLOWED_ROOTS` (plus test root in `#[cfg(test)]`).
///
/// Returns a NUL-terminated canonical path buffer on success.
pub fn validate_sandbox_path(raw: &[u8]) -> Result<Vec<u8>, i32> {
    let canonical = normalize_abs_path(raw)?;
    let no_nul = &canonical[..canonical.len() - 1];

    for &root in ALLOWED_ROOTS {
        if matches_prefix(no_nul, root) {
            return Ok(canonical);
        }
    }

    #[cfg(test)]
    {
        let extra = TEST_EXTRA_ROOT.lock();
        if !extra.is_empty() && matches_prefix(no_nul, &extra) {
            return Ok(canonical);
        }
    }

    Err(AEE_EPRIVLEVEL)
}

/// Join a search-path directory `dir` and relative filename `name`, then validate
/// against the sandbox allowlist.
pub fn join_and_validate(dir: &[u8], name: &[u8]) -> Result<Vec<u8>, i32> {
    if name.is_empty() || name.contains(&0) {
        return Err(AEE_EBADPARM);
    }
    if name[0] == b'/' {
        return validate_sandbox_path(name);
    }
    if dir.is_empty() || dir.contains(&0) {
        return Err(AEE_EPRIVLEVEL);
    }
    let total = dir.len().saturating_add(1).saturating_add(name.len());
    if total >= MAX_SANDBOX_PATH {
        return Err(AEE_EBADPARM);
    }
    let mut joined = Vec::with_capacity(total);
    joined.extend_from_slice(dir);
    if !dir.ends_with(b"/") {
        joined.push(b'/');
    }
    joined.extend_from_slice(name);
    validate_sandbox_path(&joined)
}
