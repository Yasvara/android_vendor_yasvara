// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Strict minijail / seccomp policy path & service bootstrap validator.
//!
//! Ensures the lazy `vendor.qti.media.c2@1.0-service` replacement preserves the
//! exact sandboxing posture of Qualcomm's stock binary (`/vendor/etc/seccomp_policy/
//! codec2.vendor.{base,ext}-arm64.policy`) and never silently bypasses minijail.

use crate::neon::{
    bytes_eq_neon, crc32c_hw, ends_with_neon, has_forbidden_path_bytes_neon, starts_with_neon,
};

/// Required directory prefix for vendor Codec2 seccomp policies.
pub const SECCOMP_POLICY_DIR_PREFIX: &[u8] = b"/vendor/etc/seccomp_policy/";
/// Required file suffix for seccomp policy files.
pub const SECCOMP_POLICY_SUFFIX: &[u8] = b".policy";
/// Maximum policy path length accepted (bytes).
pub const MAX_SECCOMP_PATH_LEN: usize = 256;

/// Canonical stock seccomp policy paths verified via disassembly of `vendor.qti.media.c2@1.0-service`.
pub const CANONICAL_BASE_POLICY_PATH: &[u8] =
    b"/vendor/etc/seccomp_policy/codec2.vendor.base-arm64.policy";
pub const CANONICAL_EXT_POLICY_PATH: &[u8] =
    b"/vendor/etc/seccomp_policy/codec2.vendor.ext-arm64.policy";

/// Verdict codes for [`C2SeccompCheckResult::verdict`].
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum C2SeccompVerdict {
    Valid = 0,
    InvalidBasePath = 1,
    InvalidExtPath = 2,
    InvalidBothPaths = 3,
}

/// Flat `#[repr(C)]` POD returned to C++ before invoking `android::SetUpMinijail`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct C2SeccompCheckResult {
    pub verdict: u8,
    pub base_valid: u8,
    pub ext_valid: u8,
    pub _reserved: u8,
    pub base_crc32c: u32,
    pub ext_crc32c: u32,
}

/// Validates a single vendor seccomp policy path.
#[inline]
pub fn is_valid_seccomp_path(path: &[u8]) -> bool {
    let min_len = SECCOMP_POLICY_DIR_PREFIX.len() + SECCOMP_POLICY_SUFFIX.len() + 1;
    if path.len() < min_len || path.len() > MAX_SECCOMP_PATH_LEN {
        return false;
    }
    if has_forbidden_path_bytes_neon(path) {
        return false;
    }
    if !starts_with_neon(path, SECCOMP_POLICY_DIR_PREFIX)
        || !ends_with_neon(path, SECCOMP_POLICY_SUFFIX)
    {
        return false;
    }
    // Ensure filename component directly under `/vendor/etc/seccomp_policy/` has no subdirs.
    let filename = &path[SECCOMP_POLICY_DIR_PREFIX.len()..];
    for &b in filename {
        if b == b'/' {
            return false;
        }
    }
    true
}

/// Validates both base and extension seccomp policy paths.
///
/// The base policy is ALWAYS mandatory. If `allow_empty_ext` is `true`, an empty `ext_path`
/// is permitted (matching AOSP `SetUpMinijail(base, "")` semantics); otherwise both paths
/// must be valid vendor seccomp policies.
pub fn validate_seccomp_paths(
    base_path: &[u8],
    ext_path: &[u8],
    allow_empty_ext: bool,
) -> C2SeccompCheckResult {
    let base_ok = is_valid_seccomp_path(base_path);
    let ext_ok = if ext_path.is_empty() {
        allow_empty_ext
    } else {
        is_valid_seccomp_path(ext_path)
    };

    let verdict = match (base_ok, ext_ok) {
        (true, true) => C2SeccompVerdict::Valid,
        (false, true) => C2SeccompVerdict::InvalidBasePath,
        (true, false) => C2SeccompVerdict::InvalidExtPath,
        (false, false) => C2SeccompVerdict::InvalidBothPaths,
    };

    C2SeccompCheckResult {
        verdict: verdict as u8,
        base_valid: u8::from(base_ok),
        ext_valid: u8::from(ext_ok),
        _reserved: 0,
        base_crc32c: if base_ok { crc32c_hw(base_path, 0) } else { 0 },
        ext_crc32c: if ext_ok && !ext_path.is_empty() {
            crc32c_hw(ext_path, 0)
        } else {
            0
        },
    }
}

/// Validates the AIDL `IComponentStore` instance suffix (`"/default"`).
#[inline]
pub fn is_valid_service_instance(instance: &[u8]) -> bool {
    bytes_eq_neon(instance, b"/default")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_canonical_paths_valid() {
        let res = validate_seccomp_paths(CANONICAL_BASE_POLICY_PATH, CANONICAL_EXT_POLICY_PATH, false);
        assert_eq!(res.verdict, C2SeccompVerdict::Valid as u8);
        assert_eq!(res.base_valid, 1);
        assert_eq!(res.ext_valid, 1);
        assert_ne!(res.base_crc32c, 0);
        assert_ne!(res.ext_crc32c, 0);
        assert_ne!(res.base_crc32c, res.ext_crc32c);
    }

    #[test]
    fn test_empty_ext_policy_gating() {
        let strict = validate_seccomp_paths(CANONICAL_BASE_POLICY_PATH, b"", false);
        assert_eq!(strict.verdict, C2SeccompVerdict::InvalidExtPath as u8);

        let optional = validate_seccomp_paths(CANONICAL_BASE_POLICY_PATH, b"", true);
        assert_eq!(optional.verdict, C2SeccompVerdict::Valid as u8);
        assert_eq!(optional.ext_crc32c, 0);
    }

    #[test]
    fn test_rejects_traversal_wrong_dir_and_bad_suffix() {
        for bad in [
            &b""[..],
            &b"/vendor/etc/seccomp_policy/.policy"[..],
            &b"/vendor/etc/seccomp_policy/../evil.policy"[..],
            &b"/vendor/etc/seccomp_policy/sub/codec2.policy"[..],
            &b"/data/local/tmp/codec2.policy"[..],
            &b"/vendor/etc/seccomp_policy/codec2.txt"[..],
            &b"/vendor/etc/seccomp_policy/codec2\0.policy"[..],
        ] {
            assert!(!is_valid_seccomp_path(bad), "should reject {bad:?}");
        }

        let both_bad = validate_seccomp_paths(b"/tmp/a.policy", b"/tmp/b.policy", false);
        assert_eq!(both_bad.verdict, C2SeccompVerdict::InvalidBothPaths as u8);
    }

    #[test]
    fn test_service_instance_validation() {
        assert!(is_valid_service_instance(b"/default"));
        assert!(!is_valid_service_instance(b"/default2"));
        assert!(!is_valid_service_instance(b"/software"));
        assert!(!is_valid_service_instance(b""));
    }
}
