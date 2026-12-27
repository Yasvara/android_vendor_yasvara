// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! ARM64 NEON128 hot paths for `libqmi_csi` with parity-tested scalar fallbacks.
//!
//! Optimizations:
//! - 128-byte `qmi_csi_os_params.fds` zeroing (`vst1q_u8` x 8)
//! - Branchless 8B (QRTR/IPCR `u64`) and 16B NEON128 masked client address comparison
//! - Vectorized 4-wide NEON128 `u32` handle ID table lookup (`vceqq_u32` + `vmaxvq_u32`)
//! - 64B/16B NEON128 bulk packet payload copy

use core::ptr;

/// Zeroes the 128-byte `fd_set` array inside `qmi_csi_os_params`.
#[inline]
pub fn zero_os_params_fds_scalar(fds: &mut [u64; 16]) {
    *fds = [0u64; 16];
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn zero_os_params_fds_neon_aarch64(fds: &mut [u64; 16]) {
    use core::arch::aarch64::*;
    let z = vdupq_n_u8(0);
    let p = fds.as_mut_ptr().cast::<u8>();
    vst1q_u8(p, z);
    vst1q_u8(p.add(16), z);
    vst1q_u8(p.add(32), z);
    vst1q_u8(p.add(48), z);
    vst1q_u8(p.add(64), z);
    vst1q_u8(p.add(80), z);
    vst1q_u8(p.add(96), z);
    vst1q_u8(p.add(112), z);
}

#[inline]
pub fn zero_os_params_fds(fds: &mut [u64; 16]) {
    #[cfg(target_arch = "aarch64")]
    unsafe {
        zero_os_params_fds_neon_aarch64(fds);
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        zero_os_params_fds_scalar(fds);
    }
}

/// Scalar client address equality (`len <= 16`).
#[inline]
pub fn addr_eq_scalar(a: &[u8; 16], b: &[u8; 16], len: usize) -> bool {
    let n = len.min(16);
    if n == 8 {
        let x = u64::from_ne_bytes([a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7]]);
        let y = u64::from_ne_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
        return x == y;
    }
    let mut i = 0usize;
    while i < n {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

#[cfg(target_arch = "aarch64")]
const ADDR_LEN_MASKS: [[u8; 16]; 17] = [
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [0xFF, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [0xFF, 0xFF, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [0xFF, 0xFF, 0xFF, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [0xFF, 0xFF, 0xFF, 0xFF, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0, 0, 0, 0, 0, 0, 0, 0],
    [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0, 0, 0, 0, 0, 0, 0],
    [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0, 0, 0, 0, 0, 0],
    [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0, 0, 0, 0, 0],
    [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0, 0, 0, 0],
    [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0, 0, 0],
    [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0, 0],
    [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0],
    [0xFF; 16],
];

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn addr_eq_neon_aarch64(a: &[u8; 16], b: &[u8; 16], len: usize) -> bool {
    use core::arch::aarch64::*;
    let n = len.min(16);
    if n == 8 {
        let x = u64::from_ne_bytes([a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7]]);
        let y = u64::from_ne_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
        return x == y;
    }
    let va = vld1q_u8(a.as_ptr());
    let vb = vld1q_u8(b.as_ptr());
    let mask = vld1q_u8(ADDR_LEN_MASKS[n].as_ptr());
    let diff = vandq_u8(veorq_u8(va, vb), mask);
    vmaxvq_u8(diff) == 0
}

/// Branchless 8B (`u64`) or 16B NEON128 masked client address comparison.
#[inline]
pub fn addr_eq(a: &[u8; 16], b: &[u8; 16], len: usize) -> bool {
    #[cfg(target_arch = "aarch64")]
    unsafe {
        addr_eq_neon_aarch64(a, b, len)
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        addr_eq_scalar(a, b, len)
    }
}

/// Scalar `u32` handle scan.
#[inline]
pub fn find_handle_u32_scalar(ids: &[u32], target: u32) -> Option<usize> {
    let mut i = 0usize;
    while i < ids.len() {
        if ids[i] == target {
            return Some(i);
        }
        i += 1;
    }
    None
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn find_handle_u32_neon_aarch64(ids: &[u32], target: u32) -> Option<usize> {
    use core::arch::aarch64::*;

    let vkey = vdupq_n_u32(target);
    let mut i = 0usize;
    let ptr = ids.as_ptr();
    while i + 4 <= ids.len() {
        let v = vreinterpretq_u32_u8(vld1q_u8(ptr.add(i).cast::<u8>()));
        let eq = vceqq_u32(v, vkey);
        if vmaxvq_u32(eq) != 0 {
            if *ptr.add(i) == target {
                return Some(i);
            }
            if *ptr.add(i + 1) == target {
                return Some(i + 1);
            }
            if *ptr.add(i + 2) == target {
                return Some(i + 2);
            }
            return Some(i + 3);
        }
        i += 4;
    }
    while i < ids.len() {
        if *ptr.add(i) == target {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Vectorized 4-wide NEON128 handle ID lookup.
#[inline]
pub fn find_handle_u32(ids: &[u32], target: u32) -> Option<usize> {
    #[cfg(target_arch = "aarch64")]
    unsafe {
        find_handle_u32_neon_aarch64(ids, target)
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        find_handle_u32_scalar(ids, target)
    }
}

/// Scalar non-overlapping bulk copy.
#[inline]
pub unsafe fn copy_payload_scalar(dst: *mut u8, src: *const u8, len: usize) {
    if len != 0 {
        ptr::copy_nonoverlapping(src, dst, len);
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn copy_payload_neon_aarch64(dst: *mut u8, src: *const u8, len: usize) {
    use core::arch::aarch64::*;
    let mut off = 0usize;
    while off + 64 <= len {
        let v0 = vld1q_u8(src.add(off));
        let v1 = vld1q_u8(src.add(off + 16));
        let v2 = vld1q_u8(src.add(off + 32));
        let v3 = vld1q_u8(src.add(off + 48));
        vst1q_u8(dst.add(off), v0);
        vst1q_u8(dst.add(off + 16), v1);
        vst1q_u8(dst.add(off + 32), v2);
        vst1q_u8(dst.add(off + 48), v3);
        off += 64;
    }
    while off + 16 <= len {
        let v = vld1q_u8(src.add(off));
        vst1q_u8(dst.add(off), v);
        off += 16;
    }
    if off < len {
        ptr::copy_nonoverlapping(src.add(off), dst.add(off), len - off);
    }
}

/// NEON128-accelerated packet/payload bulk copy.
#[inline]
pub unsafe fn copy_payload(dst: *mut u8, src: *const u8, len: usize) {
    if len == 0 {
        return;
    }
    #[cfg(target_arch = "aarch64")]
    {
        copy_payload_neon_aarch64(dst, src, len);
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        copy_payload_scalar(dst, src, len);
    }
}
