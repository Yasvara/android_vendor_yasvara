// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! ARM64 NEON128 primitives for `libqrtrclient` with parity-tested scalar fallbacks:
//! 1. 16-byte-aligned reusable `ResponseSlab` (4096 B) with 64 B/iter NEON128 bulk copy + zeroize
//! 2. 4-wide `vceqq_u32` flat SoA client-ID lookup (`CallbackTable`)
//! 3. 128-bit `(server_id, server_version, server_instance, 0)` NEON `ServiceKey` equality

use alloc::vec::Vec;
use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{compiler_fence, Ordering};

use crate::abi::{QrtrCallbackOps, QrtrConfig, QRTR_MAX_RSP_SIZE};

// ============================================================================
// 1. 128-bit NEON Service Key `(server_id, server_version, server_instance, 0)`
// ============================================================================

/// 16-byte-aligned 128-bit service identity key eliminating stock string-concatenation
/// collisions (e.g., `(12, 3, 4)` vs `(1, 23, 4)`) and heap allocations.
#[repr(C, align(16))]
#[derive(Clone, Copy, Debug)]
pub struct ServiceKey(pub [u32; 4]);

const _: () = {
    assert!(core::mem::size_of::<ServiceKey>() == 16);
    assert!(core::mem::align_of::<ServiceKey>() == 16);
};

impl ServiceKey {
    #[inline]
    pub const fn from_config(cfg: &QrtrConfig) -> Self {
        Self([
            cfg.server_id as u32,
            cfg.server_version as u32,
            cfg.server_instance as u32,
            0,
        ])
    }

    #[inline]
    pub fn eq_scalar(&self, other: &Self) -> bool {
        self.0 == other.0
    }

    #[cfg(target_arch = "aarch64")]
    #[inline]
    unsafe fn eq_aarch64(&self, other: &Self) -> bool {
        use core::arch::aarch64::{vceqq_u32, vld1q_u32, vminvq_u32};

        let a = vld1q_u32(self.0.as_ptr());
        let b = vld1q_u32(other.0.as_ptr());
        vminvq_u32(vceqq_u32(a, b)) != 0
    }
}

impl PartialEq for ServiceKey {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        #[cfg(target_arch = "aarch64")]
        {
            // SAFETY: ServiceKey is 16-byte aligned and NEON is baseline on AArch64.
            unsafe { self.eq_aarch64(other) }
        }
        #[cfg(not(target_arch = "aarch64"))]
        {
            self.eq_scalar(other)
        }
    }
}

impl Eq for ServiceKey {}

// ============================================================================
// 2. 64 B/iter NEON128 Bulk Copy & Zeroize + Reusable 16B-Aligned ResponseSlab
// ============================================================================

#[inline]
pub unsafe fn bulk_copy_scalar(dst: *mut u8, src: *const u8, len: usize) {
    if len > 0 {
        ptr::copy_nonoverlapping(src, dst, len);
    }
}

#[cfg(target_arch = "aarch64")]
#[inline]
unsafe fn bulk_copy_aarch64(dst: *mut u8, src: *const u8, len: usize) {
    use core::arch::aarch64::{vld1q_u8, vst1q_u8};

    if len == 0 {
        return;
    }
    let mut i = 0usize;
    while i + 64 <= len {
        let v0 = vld1q_u8(src.add(i));
        let v1 = vld1q_u8(src.add(i + 16));
        let v2 = vld1q_u8(src.add(i + 32));
        let v3 = vld1q_u8(src.add(i + 48));
        vst1q_u8(dst.add(i), v0);
        vst1q_u8(dst.add(i + 16), v1);
        vst1q_u8(dst.add(i + 32), v2);
        vst1q_u8(dst.add(i + 48), v3);
        i += 64;
    }
    while i + 16 <= len {
        let v = vld1q_u8(src.add(i));
        vst1q_u8(dst.add(i), v);
        i += 16;
    }
    if i < len {
        if len >= 16 {
            let tail = len - 16;
            let v = vld1q_u8(src.add(tail));
            vst1q_u8(dst.add(tail), v);
        } else {
            ptr::copy_nonoverlapping(src.add(i), dst.add(i), len - i);
        }
    }
}

#[inline]
pub unsafe fn bulk_copy(dst: *mut u8, src: *const u8, len: usize) {
    #[cfg(target_arch = "aarch64")]
    {
        bulk_copy_aarch64(dst, src, len);
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        bulk_copy_scalar(dst, src, len);
    }
}

#[inline]
pub unsafe fn zeroize_scalar(dst: *mut u8, len: usize) {
    if len == 0 {
        return;
    }
    ptr::write_bytes(dst, 0, len);
    compiler_fence(Ordering::SeqCst);
}

#[cfg(target_arch = "aarch64")]
#[inline]
unsafe fn zeroize_aarch64(dst: *mut u8, len: usize) {
    use core::arch::aarch64::{vdupq_n_u8, vst1q_u8};

    let zero = vdupq_n_u8(0);
    let mut i = 0usize;
    while i + 64 <= len {
        vst1q_u8(dst.add(i), zero);
        vst1q_u8(dst.add(i + 16), zero);
        vst1q_u8(dst.add(i + 32), zero);
        vst1q_u8(dst.add(i + 48), zero);
        i += 64;
    }
    while i + 16 <= len {
        vst1q_u8(dst.add(i), zero);
        i += 16;
    }
    while i < len {
        ptr::write_volatile(dst.add(i), 0);
        i += 1;
    }
    compiler_fence(Ordering::SeqCst);
}

#[inline]
pub unsafe fn zeroize_bytes(dst: *mut u8, len: usize) {
    #[cfg(target_arch = "aarch64")]
    {
        zeroize_aarch64(dst, len);
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        zeroize_scalar(dst, len);
    }
}

/// 16-byte-aligned reusable response slab (4096 B).
///
/// Replaces proprietary per-response `new[]`/`delete[]` churn AND fixes the
/// proprietary `~QRTRClientService()` `rsp_buf_` memory leak by scrubbing and
/// releasing cleanly on `Drop`.
#[repr(C, align(16))]
pub struct ResponseSlab {
    buf: [u8; QRTR_MAX_RSP_SIZE],
    len: usize,
}

const _: () = assert!(core::mem::align_of::<ResponseSlab>() == 16);

impl ResponseSlab {
    #[inline]
    pub const fn new() -> Self {
        Self {
            buf: [0u8; QRTR_MAX_RSP_SIZE],
            len: 0,
        }
    }

    #[inline]
    pub fn copy_from_bytes(&mut self, src: &[u8]) -> usize {
        let n = src.len().min(QRTR_MAX_RSP_SIZE);
        unsafe {
            bulk_copy(self.buf.as_mut_ptr(), src.as_ptr(), n);
        }
        self.len = n;
        n
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.len
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        &self.buf[..self.len]
    }

    #[inline]
    pub fn as_mut_ptr(&mut self) -> *mut u8 {
        self.buf.as_mut_ptr()
    }

    #[inline]
    pub fn scrub(&mut self) {
        unsafe {
            zeroize_bytes(self.buf.as_mut_ptr(), QRTR_MAX_RSP_SIZE);
        }
        self.len = 0;
    }
}

impl Default for ResponseSlab {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for ResponseSlab {
    fn drop(&mut self) {
        self.scrub();
    }
}

// ============================================================================
// 3. 4-Wide NEON128 `vceqq_u32` Flat SoA Client Callback Table
// ============================================================================

#[inline]
pub fn find_u32_scalar(ids: &[u32], needle: u32) -> Option<usize> {
    for (i, &id) in ids.iter().enumerate() {
        if id == needle {
            return Some(i);
        }
    }
    None
}

#[cfg(target_arch = "aarch64")]
#[inline]
unsafe fn find_u32_aarch64(ids: &[u32], needle: u32) -> Option<usize> {
    use core::arch::aarch64::{
        vceqq_u32, vdupq_n_u32, vget_lane_u64, vld1q_u32, vreinterpret_u64_u8,
        vreinterpretq_u16_u32, vshrn_n_u16,
    };

    let len = ids.len();
    let ptr = ids.as_ptr();
    let target = vdupq_n_u32(needle);
    let mut i = 0usize;

    while i + 4 <= len {
        let v = vld1q_u32(ptr.add(i));
        let cmp = vceqq_u32(v, target);
        let shrn = vshrn_n_u16::<4>(vreinterpretq_u16_u32(cmp));
        let mask = vget_lane_u64::<0>(vreinterpret_u64_u8(shrn));
        if mask != 0 {
            return Some(i + ((mask.trailing_zeros() >> 4) as usize));
        }
        i += 4;
    }

    while i < len {
        if *ptr.add(i) == needle {
            return Some(i);
        }
        i += 1;
    }
    None
}

#[inline]
pub fn find_u32_simd(ids: &[u32], needle: u32) -> Option<usize> {
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: `ids` slice bounds are enforced; NEON is baseline on AArch64.
        unsafe { find_u32_aarch64(ids, needle) }
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        find_u32_scalar(ids, needle)
    }
}

#[derive(Clone, Copy)]
pub struct CallbackEntry {
    pub ctx: *mut c_void,
    pub ops: QrtrCallbackOps,
}

// SAFETY: `ctx` points to caller's `QRTRCallbackInterface` (thread-safe per SDM contract).
unsafe impl Send for CallbackEntry {}
unsafe impl Sync for CallbackEntry {}

/// Flat Structure-of-Arrays (SoA) client callback registry replacing `std::map`.
///
/// Contiguous `ids: Vec<u32>` enables 4-wide NEON128 `vceqq_u32` client lookup and
/// L1-friendly linear iteration on `OnServerReady` / `OnServerExit`.
pub struct CallbackTable {
    ids: Vec<u32>,
    entries: Vec<CallbackEntry>,
}

impl CallbackTable {
    #[inline]
    pub const fn new() -> Self {
        Self {
            ids: Vec::new(),
            entries: Vec::new(),
        }
    }

    /// Inserts `(client_id, entry)` if not already present (matches stock `map::emplace`).
    pub fn register(&mut self, client_id: u32, entry: CallbackEntry) -> bool {
        if find_u32_simd(&self.ids, client_id).is_some() {
            return false;
        }
        self.ids.push(client_id);
        self.entries.push(entry);
        true
    }

    /// Removes `client_id` in O(1) swap-remove; returns whether it existed.
    pub fn unregister(&mut self, client_id: u32) -> bool {
        if let Some(idx) = find_u32_simd(&self.ids, client_id) {
            self.ids.swap_remove(idx);
            self.entries.swap_remove(idx);
            true
        } else {
            false
        }
    }

    #[inline]
    pub fn lookup(&self, client_id: u32) -> Option<CallbackEntry> {
        find_u32_simd(&self.ids, client_id).map(|idx| self.entries[idx])
    }

    #[inline]
    pub fn snapshot(&self) -> Vec<CallbackEntry> {
        self.entries.clone()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.ids.is_empty()
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.ids.len()
    }
}

impl Default for CallbackTable {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}
