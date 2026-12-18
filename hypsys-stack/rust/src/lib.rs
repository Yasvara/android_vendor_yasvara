// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Yasvara `#![no_std]` path and bounds validation core for `hypsys_vendor`
//! (`vendor.xiaomi.hardware.misys.common.IMiSysImpl/default`).
//!
//! Zero heap allocations, zero external dependencies, deterministic bounds checks.

#![cfg_attr(not(test), no_std)]

use core::slice;

pub const YAS_HYPSYS_OK: i32 = 0;
pub const YAS_HYPSYS_ERR_INVALID_PATH: i32 = -1;
pub const YAS_HYPSYS_ERR_EMPTY_ARG: i32 = -2;
pub const YAS_HYPSYS_ERR_SIZE: i32 = -22;

pub const YAS_HYPSYS_DEFAULT_DIR_MODE: u32 = 0o755;

#[cfg(all(not(test), feature = "standalone"))]
#[panic_handler]
fn panic_handler(_info: &core::panic::PanicInfo) -> ! {
    loop {
        core::hint::spin_loop();
    }
}

#[inline]
fn has_nul(bytes: &[u8]) -> bool {
    let mut i = 0;
    #[cfg(target_arch = "aarch64")]
    {
        use core::arch::aarch64::{vld1q_u8, vminvq_u8};
        while i + 16 <= bytes.len() {
            // SAFETY: `i + 16 <= bytes.len()`, and NEON is mandatory on AArch64.
            let chunk = unsafe { vld1q_u8(bytes.as_ptr().add(i)) };
            if unsafe { vminvq_u8(chunk) } == 0 {
                return true;
            }
            i += 16;
        }
    }
    while i < bytes.len() {
        if bytes[i] == 0 {
            return true;
        }
        i += 1;
    }
    false
}

/// Joins `dir` and optional `name` into `out` with a trailing NUL byte.
///
/// Matches Xiaomi `MiSysImpl::handlePath()` semantics:
/// - Empty `dir` returns `YAS_HYPSYS_ERR_EMPTY_ARG`.
/// - Non-empty `name` starting with `'/'` returns `YAS_HYPSYS_ERR_INVALID_PATH`.
/// - Inserts `'/'` between `dir` and `name` if `name` is non-empty and `dir`
///   does not already end with `'/'`.
/// - Rejects embedded NUL bytes and buffer overflows.
pub fn join_path(dir: &[u8], name: &[u8], out: &mut [u8]) -> Result<usize, i32> {
    if dir.is_empty() {
        return Err(YAS_HYPSYS_ERR_EMPTY_ARG);
    }
    if has_nul(dir) || has_nul(name) {
        return Err(YAS_HYPSYS_ERR_INVALID_PATH);
    }
    if !name.is_empty() && name[0] == b'/' {
        return Err(YAS_HYPSYS_ERR_INVALID_PATH);
    }

    let need_slash = !name.is_empty() && dir[dir.len() - 1] != b'/';
    let total = dir
        .len()
        .checked_add(usize::from(need_slash))
        .and_then(|v| v.checked_add(name.len()))
        .ok_or(YAS_HYPSYS_ERR_INVALID_PATH)?;

    if total + 1 > out.len() {
        return Err(YAS_HYPSYS_ERR_INVALID_PATH);
    }

    let mut pos = 0;
    out[pos..pos + dir.len()].copy_from_slice(dir);
    pos += dir.len();
    if need_slash {
        out[pos] = b'/';
        pos += 1;
    }
    if !name.is_empty() {
        out[pos..pos + name.len()].copy_from_slice(name);
        pos += name.len();
    }
    out[pos] = 0;
    Ok(pos)
}

#[inline]
pub fn validate_size(size: i64, max_bytes: i64) -> i32 {
    if size <= 0 || max_bytes <= 0 || size > max_bytes {
        YAS_HYPSYS_ERR_SIZE
    } else {
        YAS_HYPSYS_OK
    }
}

#[inline]
pub fn sanitize_mode(mode: i32) -> u32 {
    if mode <= 0 {
        YAS_HYPSYS_DEFAULT_DIR_MODE
    } else {
        (mode as u32) & 0o7777
    }
}

#[no_mangle]
pub unsafe extern "C" fn yas_hypsys_join_path(
    dir: *const u8,
    dir_len: usize,
    name: *const u8,
    name_len: usize,
    out: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> i32 {
    if out.is_null() || out_cap == 0 || (dir.is_null() && dir_len > 0) || (name.is_null() && name_len > 0)
    {
        return YAS_HYPSYS_ERR_INVALID_PATH;
    }

    let dir_slice = if dir_len == 0 {
        &[]
    } else {
        slice::from_raw_parts(dir, dir_len)
    };
    let name_slice = if name_len == 0 {
        &[]
    } else {
        slice::from_raw_parts(name, name_len)
    };
    let out_slice = slice::from_raw_parts_mut(out, out_cap);

    match join_path(dir_slice, name_slice, out_slice) {
        Ok(len) => {
            if !out_len.is_null() {
                *out_len = len;
            }
            YAS_HYPSYS_OK
        }
        Err(err) => {
            out_slice[0] = 0;
            if !out_len.is_null() {
                *out_len = 0;
            }
            err
        }
    }
}

#[no_mangle]
pub extern "C" fn yas_hypsys_validate_size(size: i64, max_bytes: i64) -> i32 {
    validate_size(size, max_bytes)
}

#[no_mangle]
pub extern "C" fn yas_hypsys_sanitize_mode(mode: i32) -> u32 {
    sanitize_mode(mode)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn join_path_inserts_slash_when_missing() {
        let mut buf = [0u8; 64];
        let len = join_path(b"/mnt/vendor/persist", b"cal.bin", &mut buf).unwrap();
        assert_eq!(&buf[..len], b"/mnt/vendor/persist/cal.bin");
        assert_eq!(buf[len], 0);
    }

    #[test]
    fn join_path_preserves_existing_trailing_slash() {
        let mut buf = [0u8; 64];
        let len = join_path(b"/mnt/vendor/persist/", b"cal.bin", &mut buf).unwrap();
        assert_eq!(&buf[..len], b"/mnt/vendor/persist/cal.bin");
        assert_eq!(buf[len], 0);
    }

    #[test]
    fn join_path_allows_empty_name() {
        let mut buf = [0u8; 64];
        let len = join_path(b"/data/vendor/foo", b"", &mut buf).unwrap();
        assert_eq!(&buf[..len], b"/data/vendor/foo");
        assert_eq!(buf[len], 0);
    }

    #[test]
    fn join_path_rejects_leading_slash_in_name() {
        let mut buf = [0u8; 64];
        assert_eq!(
            join_path(b"/mnt/vendor/persist", b"/etc/passwd", &mut buf),
            Err(YAS_HYPSYS_ERR_INVALID_PATH)
        );
    }

    #[test]
    fn join_path_rejects_empty_dir_and_embedded_nul() {
        let mut buf = [0u8; 64];
        assert_eq!(join_path(b"", b"a", &mut buf), Err(YAS_HYPSYS_ERR_EMPTY_ARG));
        assert_eq!(
            join_path(b"/tmp", b"a\0b", &mut buf),
            Err(YAS_HYPSYS_ERR_INVALID_PATH)
        );
    }

    #[test]
    fn join_path_rejects_overflow() {
        let mut buf = [0u8; 8];
        assert_eq!(
            join_path(b"/mnt/vendor", b"file", &mut buf),
            Err(YAS_HYPSYS_ERR_INVALID_PATH)
        );
    }

    #[test]
    fn validate_size_bounds() {
        assert_eq!(validate_size(0, 1024), YAS_HYPSYS_ERR_SIZE);
        assert_eq!(validate_size(-1, 1024), YAS_HYPSYS_ERR_SIZE);
        assert_eq!(validate_size(1025, 1024), YAS_HYPSYS_ERR_SIZE);
        assert_eq!(validate_size(1024, 1024), YAS_HYPSYS_OK);
        assert_eq!(validate_size(1, 1024), YAS_HYPSYS_OK);
    }

    #[test]
    fn sanitize_mode_masks_and_defaults() {
        assert_eq!(sanitize_mode(0), 0o755);
        assert_eq!(sanitize_mode(-1), 0o755);
        assert_eq!(sanitize_mode(0o770), 0o770);
        assert_eq!(sanitize_mode(0x1ffff), 0o7777);
    }
}
