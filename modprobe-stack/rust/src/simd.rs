// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! AArch64 NEON 128-bit (`core::arch::aarch64::*`, NO SVE) byte scanning and
//! `-` → `_` module-name normalization primitives with parity-tested scalar
//! fallbacks for host `x86_64` and non-NEON targets.

/// Issues a non-faulting L1 read prefetch hint for linear scans of large
/// `modules.dep` / `modules.alias` buffers.
#[inline(always)]
pub fn prefetch_read(ptr: *const u8) {
    #[cfg(feature = "yasvara_hw")]
    {
        yasvara_hw::mem::prefetch_read_l1(ptr);
    }
    #[cfg(not(feature = "yasvara_hw"))]
    {
        #[cfg(target_arch = "aarch64")]
        // SAFETY: `prfm` is a non-faulting architectural prefetch hint.
        unsafe {
            core::arch::asm!(
                "prfm pldl1keep, [{p}]",
                p = in(reg) ptr,
                options(nostack, preserves_flags, readonly)
            );
        }
        #[cfg(not(target_arch = "aarch64"))]
        {
            let _ = ptr;
        }
    }
}

/// Returns `true` when the AArch64 128-bit NEON fast path is active.
#[inline]
pub fn neon_active() -> bool {
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    {
        true
    }
    #[cfg(all(target_arch = "aarch64", not(target_feature = "neon")))]
    {
        has_neon_runtime()
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        false
    }
}

#[cfg(all(target_arch = "aarch64", not(target_feature = "neon")))]
#[inline]
fn has_neon_runtime() -> bool {
    #[cfg(feature = "yasvara_hw")]
    {
        yasvara_hw::caps::has_neon()
    }
    #[cfg(not(feature = "yasvara_hw"))]
    {
        std::arch::is_aarch64_feature_detected!("neon")
    }
}

// ---------------------------------------------------------------------------
// Scalar reference implementations (also used for tails & host parity tests)
// ---------------------------------------------------------------------------

/// Scalar forward search for a single byte `needle` starting at `start`.
#[inline]
pub fn find_byte_scalar(haystack: &[u8], start: usize, needle: u8) -> Option<usize> {
    if start >= haystack.len() {
        return None;
    }
    let mut i = start;
    while i < haystack.len() {
        if haystack[i] == needle {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Scalar forward search for `\n` starting at `start`.
#[inline]
pub fn find_newline_scalar(haystack: &[u8], start: usize) -> Option<usize> {
    find_byte_scalar(haystack, start, b'\n')
}

/// Returns `true` if `b` is ASCII horizontal/line whitespace (`' '`, `'\t'`, `'\r'`, `'\n'`).
#[inline(always)]
pub const fn is_ascii_ws(b: u8) -> bool {
    b == b' ' || b == b'\t' || b == b'\r' || b == b'\n'
}

/// Returns `true` if `b` is horizontal whitespace (`' '`, `'\t'`, `'\r'`).
#[inline(always)]
pub const fn is_horizontal_ws(b: u8) -> bool {
    b == b' ' || b == b'\t' || b == b'\r'
}

/// Scalar forward search for ASCII whitespace (`' '`, `'\t'`, `'\r'`, `'\n'`).
#[inline]
pub fn find_ws_scalar(haystack: &[u8], start: usize) -> Option<usize> {
    if start >= haystack.len() {
        return None;
    }
    let mut i = start;
    while i < haystack.len() {
        if is_ascii_ws(haystack[i]) {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Scalar forward skip over horizontal whitespace (`' '`, `'\t'`, `'\r'`).
/// Returns the index of the first non-horizontal-ws byte, or `haystack.len()`.
#[inline]
pub fn skip_horizontal_ws_scalar(haystack: &[u8], start: usize) -> usize {
    let mut i = start.min(haystack.len());
    while i < haystack.len() && is_horizontal_ws(haystack[i]) {
        i += 1;
    }
    i
}

/// Scalar forward search for `':'` or ASCII whitespace (`' '`, `'\t'`, `'\r'`, `'\n'`).
#[inline]
pub fn find_colon_or_ws_scalar(haystack: &[u8], start: usize) -> Option<usize> {
    if start >= haystack.len() {
        return None;
    }
    let mut i = start;
    while i < haystack.len() {
        let b = haystack[i];
        if b == b':' || is_ascii_ws(b) {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Scalar copy with `-` (`0x2D`) normalized to `_` (`0x5F`).
#[inline]
pub fn normalize_dashes_scalar(src: &[u8], dst: &mut [u8]) {
    let len = src.len().min(dst.len());
    let mut i = 0usize;
    while i < len {
        let b = src[i];
        dst[i] = if b == b'-' { b'_' } else { b };
        i += 1;
    }
}

/// Scalar in-place normalization of `-` (`0x2D`) to `_` (`0x5F`).
#[inline]
pub fn normalize_dashes_in_place_scalar(buf: &mut [u8]) {
    let mut i = 0usize;
    while i < buf.len() {
        if buf[i] == b'-' {
            buf[i] = b'_';
        }
        i += 1;
    }
}

// ---------------------------------------------------------------------------
// AArch64 NEON 128-bit implementations (Cortex-A720, zero SVE)
// ---------------------------------------------------------------------------

#[cfg(target_arch = "aarch64")]
#[allow(unused_unsafe)]
mod aarch64_neon {
    use core::arch::aarch64::{
        uint8x16_t, vaddv_u8, vandq_u8, vbslq_u8, vceqq_u8, vdupq_n_u8, vget_high_u8, vget_low_u8,
        vld1q_u8, vmaxvq_u8, vmvnq_u8, vorrq_u8, vst1q_u8,
    };

    use super::{
        find_byte_scalar, find_colon_or_ws_scalar, find_ws_scalar,
        normalize_dashes_in_place_scalar, normalize_dashes_scalar, prefetch_read,
        skip_horizontal_ws_scalar,
    };

    /// Lane-to-bitmask weights: lanes 0..7 map to bits 0..7 of low half,
    /// lanes 8..15 map to bits 0..7 of high half.
    const BIT_WEIGHTS: [u8; 16] = [
        1, 2, 4, 8, 16, 32, 64, 128, 1, 2, 4, 8, 16, 32, 64, 128,
    ];

    /// Converts a 16-lane `0xFF`/`0x00` comparison mask into a 16-bit lane bitmask
    /// and returns the first matching lane offset (`0..16`).
    ///
    /// # Safety
    /// Caller must ensure `cmp` has at least one non-zero lane and NEON is enabled.
    #[target_feature(enable = "neon")]
    #[inline]
    unsafe fn first_match_lane(cmp: uint8x16_t, weights: uint8x16_t) -> usize {
        // SAFETY: NEON target feature is enabled by function attribute.
        unsafe {
            let masked = vandq_u8(cmp, weights);
            let lo = vaddv_u8(vget_low_u8(masked)) as u16;
            let hi = vaddv_u8(vget_high_u8(masked)) as u16;
            let bitmask = lo | (hi << 8);
            bitmask.trailing_zeros() as usize
        }
    }

    #[target_feature(enable = "neon")]
    pub unsafe fn find_byte_neon(haystack: &[u8], start: usize, needle: u8) -> Option<usize> {
        let len = haystack.len();
        if start >= len {
            return None;
        }
        let ptr = haystack.as_ptr();
        // SAFETY: NEON is enabled; all pointer offsets are strictly checked against `len`.
        unsafe {
            let v_needle = vdupq_n_u8(needle);
            let v_weights = vld1q_u8(BIT_WEIGHTS.as_ptr());
            let mut i = start;
            while i + 16 <= len {
                if i + 256 < len {
                    prefetch_read(ptr.add(i + 256));
                }
                let chunk = vld1q_u8(ptr.add(i));
                let cmp = vceqq_u8(chunk, v_needle);
                if vmaxvq_u8(cmp) != 0 {
                    return Some(i + first_match_lane(cmp, v_weights));
                }
                i += 16;
            }
            find_byte_scalar(haystack, i, needle)
        }
    }

    #[target_feature(enable = "neon")]
    pub unsafe fn find_ws_neon(haystack: &[u8], start: usize) -> Option<usize> {
        let len = haystack.len();
        if start >= len {
            return None;
        }
        let ptr = haystack.as_ptr();
        // SAFETY: NEON is enabled; all pointer offsets are strictly checked against `len`.
        unsafe {
            let v_sp = vdupq_n_u8(b' ');
            let v_tab = vdupq_n_u8(b'\t');
            let v_cr = vdupq_n_u8(b'\r');
            let v_lf = vdupq_n_u8(b'\n');
            let v_weights = vld1q_u8(BIT_WEIGHTS.as_ptr());
            let mut i = start;
            while i + 16 <= len {
                let chunk = vld1q_u8(ptr.add(i));
                let m0 = vorrq_u8(vceqq_u8(chunk, v_sp), vceqq_u8(chunk, v_tab));
                let m1 = vorrq_u8(vceqq_u8(chunk, v_cr), vceqq_u8(chunk, v_lf));
                let cmp = vorrq_u8(m0, m1);
                if vmaxvq_u8(cmp) != 0 {
                    return Some(i + first_match_lane(cmp, v_weights));
                }
                i += 16;
            }
            find_ws_scalar(haystack, i)
        }
    }

    #[target_feature(enable = "neon")]
    pub unsafe fn skip_horizontal_ws_neon(haystack: &[u8], start: usize) -> usize {
        let len = haystack.len();
        let mut i = start.min(len);
        let ptr = haystack.as_ptr();
        // SAFETY: NEON is enabled; all pointer offsets are strictly checked against `len`.
        unsafe {
            let v_sp = vdupq_n_u8(b' ');
            let v_tab = vdupq_n_u8(b'\t');
            let v_cr = vdupq_n_u8(b'\r');
            let v_weights = vld1q_u8(BIT_WEIGHTS.as_ptr());
            while i + 16 <= len {
                let chunk = vld1q_u8(ptr.add(i));
                let is_ws = vorrq_u8(
                    vorrq_u8(vceqq_u8(chunk, v_sp), vceqq_u8(chunk, v_tab)),
                    vceqq_u8(chunk, v_cr),
                );
                let not_ws = vmvnq_u8(is_ws);
                if vmaxvq_u8(not_ws) != 0 {
                    return i + first_match_lane(not_ws, v_weights);
                }
                i += 16;
            }
            skip_horizontal_ws_scalar(haystack, i)
        }
    }

    #[target_feature(enable = "neon")]
    pub unsafe fn find_colon_or_ws_neon(haystack: &[u8], start: usize) -> Option<usize> {
        let len = haystack.len();
        if start >= len {
            return None;
        }
        let ptr = haystack.as_ptr();
        // SAFETY: NEON is enabled; all pointer offsets are strictly checked against `len`.
        unsafe {
            let v_colon = vdupq_n_u8(b':');
            let v_sp = vdupq_n_u8(b' ');
            let v_tab = vdupq_n_u8(b'\t');
            let v_cr = vdupq_n_u8(b'\r');
            let v_lf = vdupq_n_u8(b'\n');
            let v_weights = vld1q_u8(BIT_WEIGHTS.as_ptr());
            let mut i = start;
            while i + 16 <= len {
                let chunk = vld1q_u8(ptr.add(i));
                let m0 = vorrq_u8(vceqq_u8(chunk, v_colon), vceqq_u8(chunk, v_sp));
                let m1 = vorrq_u8(vceqq_u8(chunk, v_tab), vceqq_u8(chunk, v_cr));
                let cmp = vorrq_u8(vorrq_u8(m0, m1), vceqq_u8(chunk, v_lf));
                if vmaxvq_u8(cmp) != 0 {
                    return Some(i + first_match_lane(cmp, v_weights));
                }
                i += 16;
            }
            find_colon_or_ws_scalar(haystack, i)
        }
    }

    #[target_feature(enable = "neon")]
    pub unsafe fn normalize_dashes_neon(src: &[u8], dst: &mut [u8]) {
        let len = src.len().min(dst.len());
        let s_ptr = src.as_ptr();
        let d_ptr = dst.as_mut_ptr();
        // SAFETY: NEON is enabled; `i + 16 <= len <= min(src.len(), dst.len())`.
        unsafe {
            let v_dash = vdupq_n_u8(b'-');
            let v_under = vdupq_n_u8(b'_');
            let mut i = 0usize;
            while i + 16 <= len {
                let v = vld1q_u8(s_ptr.add(i));
                let mask = vceqq_u8(v, v_dash);
                let out = vbslq_u8(mask, v_under, v);
                vst1q_u8(d_ptr.add(i), out);
                i += 16;
            }
            if i < len {
                normalize_dashes_scalar(&src[i..len], &mut dst[i..len]);
            }
        }
    }

    #[target_feature(enable = "neon")]
    pub unsafe fn normalize_dashes_in_place_neon(buf: &mut [u8]) {
        let len = buf.len();
        let ptr = buf.as_mut_ptr();
        // SAFETY: NEON is enabled; `i + 16 <= len`.
        unsafe {
            let v_dash = vdupq_n_u8(b'-');
            let v_under = vdupq_n_u8(b'_');
            let mut i = 0usize;
            while i + 16 <= len {
                let v = vld1q_u8(ptr.add(i));
                let mask = vceqq_u8(v, v_dash);
                let out = vbslq_u8(mask, v_under, v);
                vst1q_u8(ptr.add(i), out);
                i += 16;
            }
            if i < len {
                normalize_dashes_in_place_scalar(&mut buf[i..]);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Public dispatch entry points (compile-time fast path on ARMv9-a + NEON)
// ---------------------------------------------------------------------------

/// Finds the first occurrence of `needle` at or after `start` using 128-bit NEON on AArch64.
#[inline]
pub fn find_byte(haystack: &[u8], start: usize, needle: u8) -> Option<usize> {
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    {
        // SAFETY: NEON is enabled at compile time.
        unsafe { aarch64_neon::find_byte_neon(haystack, start, needle) }
    }
    #[cfg(all(target_arch = "aarch64", not(target_feature = "neon")))]
    {
        if has_neon_runtime() {
            // SAFETY: Runtime NEON capability verified above.
            return unsafe { aarch64_neon::find_byte_neon(haystack, start, needle) };
        }
        find_byte_scalar(haystack, start, needle)
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        find_byte_scalar(haystack, start, needle)
    }
}

/// Finds the first `\n` at or after `start` using 128-bit NEON on AArch64.
#[inline]
pub fn find_newline(haystack: &[u8], start: usize) -> Option<usize> {
    find_byte(haystack, start, b'\n')
}

/// Finds the first ASCII whitespace byte (`' '`, `'\t'`, `'\r'`, `'\n'`) at or after `start`.
#[inline]
pub fn find_ws(haystack: &[u8], start: usize) -> Option<usize> {
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    {
        // SAFETY: NEON is enabled at compile time.
        unsafe { aarch64_neon::find_ws_neon(haystack, start) }
    }
    #[cfg(all(target_arch = "aarch64", not(target_feature = "neon")))]
    {
        if has_neon_runtime() {
            // SAFETY: Runtime NEON capability verified above.
            return unsafe { aarch64_neon::find_ws_neon(haystack, start) };
        }
        find_ws_scalar(haystack, start)
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        find_ws_scalar(haystack, start)
    }
}

/// Skips horizontal whitespace (`' '`, `'\t'`, `'\r'`) starting at `start`.
#[inline]
pub fn skip_horizontal_ws(haystack: &[u8], start: usize) -> usize {
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    {
        // SAFETY: NEON is enabled at compile time.
        unsafe { aarch64_neon::skip_horizontal_ws_neon(haystack, start) }
    }
    #[cfg(all(target_arch = "aarch64", not(target_feature = "neon")))]
    {
        if has_neon_runtime() {
            // SAFETY: Runtime NEON capability verified above.
            return unsafe { aarch64_neon::skip_horizontal_ws_neon(haystack, start) };
        }
        skip_horizontal_ws_scalar(haystack, start)
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        skip_horizontal_ws_scalar(haystack, start)
    }
}

/// Finds the first `':'` or ASCII whitespace byte at or after `start`.
#[inline]
pub fn find_colon_or_ws(haystack: &[u8], start: usize) -> Option<usize> {
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    {
        // SAFETY: NEON is enabled at compile time.
        unsafe { aarch64_neon::find_colon_or_ws_neon(haystack, start) }
    }
    #[cfg(all(target_arch = "aarch64", not(target_feature = "neon")))]
    {
        if has_neon_runtime() {
            // SAFETY: Runtime NEON capability verified above.
            return unsafe { aarch64_neon::find_colon_or_ws_neon(haystack, start) };
        }
        find_colon_or_ws_scalar(haystack, start)
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        find_colon_or_ws_scalar(haystack, start)
    }
}

/// Copies `src` into `dst` while normalizing `-` to `_` via 128-bit NEON (`vceqq_u8` + `vbslq_u8`).
#[inline]
pub fn normalize_dashes(src: &[u8], dst: &mut [u8]) {
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    {
        // SAFETY: NEON is enabled at compile time.
        unsafe { aarch64_neon::normalize_dashes_neon(src, dst) }
    }
    #[cfg(all(target_arch = "aarch64", not(target_feature = "neon")))]
    {
        if has_neon_runtime() {
            // SAFETY: Runtime NEON capability verified above.
            unsafe { aarch64_neon::normalize_dashes_neon(src, dst) };
            return;
        }
        normalize_dashes_scalar(src, dst)
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        normalize_dashes_scalar(src, dst)
    }
}

/// Normalizes `-` to `_` in place via 128-bit NEON (`vceqq_u8` + `vbslq_u8`).
#[inline]
pub fn normalize_dashes_in_place(buf: &mut [u8]) {
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    {
        // SAFETY: NEON is enabled at compile time.
        unsafe { aarch64_neon::normalize_dashes_in_place_neon(buf) }
    }
    #[cfg(all(target_arch = "aarch64", not(target_feature = "neon")))]
    {
        if has_neon_runtime() {
            // SAFETY: Runtime NEON capability verified above.
            unsafe { aarch64_neon::normalize_dashes_in_place_neon(buf) };
            return;
        }
        normalize_dashes_in_place_scalar(buf)
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        normalize_dashes_in_place_scalar(buf)
    }
}

/// Canonicalizes a kernel module path or name:
/// - Strips leading directory components (`.../foo-bar.ko` -> `foo-bar.ko`)
/// - Strips trailing `.ko` extension (if present)
/// - Normalizes `-` → `_` using the NEON/scalar fast path
/// - Rejects empty names, `.` / `..`, NUL bytes, and non-UTF8 bytes.
pub fn canonicalize_module_name(raw: &[u8]) -> Option<String> {
    if raw.is_empty() {
        return None;
    }

    // Find last '/'
    let mut start = 0usize;
    let mut idx = raw.len();
    while idx > 0 {
        idx -= 1;
        if raw[idx] == b'/' {
            start = idx + 1;
            break;
        }
    }

    let mut end = raw.len();
    if end >= start + 3 && &raw[end - 3..end] == b".ko" {
        end -= 3;
    }

    if start >= end {
        return None;
    }

    let slice = &raw[start..end];
    if slice == b"." || slice == b".." {
        return None;
    }
    if find_byte(slice, 0, 0).is_some() {
        return None;
    }
    let _ = core::str::from_utf8(slice).ok()?;

    let mut out = vec![0u8; slice.len()];
    normalize_dashes(slice, &mut out);
    // SAFETY: `slice` was validated as UTF-8, and replacing ASCII `'-'` (0x2D)
    // with ASCII `'_'` (0x5F) preserves valid UTF-8.
    Some(unsafe { String::from_utf8_unchecked(out) })
}
