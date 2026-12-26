// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: GPL-3.0-or-later

//! Unified attestation cryptography, keybox store/parser, file cache, and X.509 leaf /
//! `PURPOSE_ATTEST_KEY` re-signer shared directly by `keystore2` and `libyasvara_integrity_jni`.

pub mod cache;
pub mod keybox;
pub mod patcher;
pub mod policy;
pub mod sw_tee;

use core::fmt;
use core::ops::Deref;
use core::sync::atomic::{compiler_fence, Ordering};

/// Overwrites every byte in `buf` with `0` using volatile writes + a `SeqCst` compiler fence
/// so LLVM/rustc dead-store elimination cannot elide secret wiping.
#[inline]
pub fn zeroize_slice(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid, aligned mutable reference to a `u8` inside `buf`.
        unsafe { core::ptr::write_volatile(b as *mut u8, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

/// RAII wrapper for sensitive DER/PKCS#8 key material that zeroizes its backing heap buffer
/// on `Drop` (including early `?` error returns) with zero external crate dependencies.
#[derive(Clone, PartialEq, Eq)]
pub struct ZeroizingBytes(Vec<u8>);

impl ZeroizingBytes {
    #[inline]
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }
}

impl Deref for ZeroizingBytes {
    type Target = [u8];

    #[inline]
    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl AsRef<[u8]> for ZeroizingBytes {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for ZeroizingBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ZeroizingBytes([REDACTED; {}])", self.0.len())
    }
}

impl Drop for ZeroizingBytes {
    fn drop(&mut self) {
        zeroize_slice(&mut self.0);
    }
}

extern "C" {
    fn yasvara_verify_x509_signature(
        cert_buf: *const u8,
        cert_len: usize,
        issuer_buf: *const u8,
        issuer_len: usize,
    ) -> bool;
}

/// Uses BoringSSL `X509_verify` to verify that `cert_der` was signed by `issuer_der`'s public key.
/// Supports cross-curve/digest combinations (e.g. P-384 intermediate signing a P-256 batch cert).
pub fn verify_x509_signature(cert_der: &[u8], issuer_der: &[u8]) -> bool {
    if cert_der.is_empty() || issuer_der.is_empty() {
        return false;
    }
    // SAFETY: `yasvara_verify_x509_signature` reads only within the supplied slices and retains
    // no pointers after returning.
    unsafe {
        yasvara_verify_x509_signature(
            cert_der.as_ptr(),
            cert_der.len(),
            issuer_der.as_ptr(),
            issuer_der.len(),
        )
    }
}
