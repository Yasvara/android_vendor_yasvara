// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Resik (`libresik_core`) — Zero-dependency Rust storage intelligence and
//! descriptor-validated TOCTOU-safe maintenance engine for Yasvara OS (`yasvara-17.0`).
//!
//! Categories & Subsystems:
//! - `AppCache`        : Expendable app caches & transient WebView/GPU shader data
//! - `OrphanedData`    : Uninstalled app leftovers corroborated with `packages.xml`
//! - `ClutterAndTemp`  : Thumbnails, temp files, logs, `LOST.DIR`, empty folders & stale APKs
//! - `ExactDuplicate`  : 5-stage duplicate engine with mandatory 64 KiB byte-for-byte verification
//! - `CustomRule`      : User-defined structured non-wildcard cleanup rules
//! - `StorageBreakdown`: Measured logical vs. physical block attribution, large files & dir rollups
//! - `RecoveryBin`     : Atomic same-mount quarantine vault with selective restore, TTL & quota guard

use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::{CStr, CString, OsStr};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::raw::{c_char, c_int};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::panic::{self, AssertUnwindSafe};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

/// Default persistent state directory owned by `root:system` (`0770`).
pub const DEFAULT_STATE_DIR: &str = "/data/system/resik";
/// Maximum distinct `(st_dev, st_ino)` directories visited in a single scan pass.
pub const MAX_VISITED_DIRS: usize = 500_000;
/// Maximum candidate files indexed in a single scan pass.
pub const MAX_INDEXED_FILES: usize = 350_000;
/// Default minimum file size for Exact Duplicate detection (64 KiB).
pub const DEFAULT_MIN_DUP_SIZE: u64 = 64 * 1024;
/// Default Recovery Bin retention window (7 days).
pub const DEFAULT_RECOVERY_RETENTION_DAYS: u32 = 7;
/// Default Recovery Bin quota (2 GiB).
pub const DEFAULT_RECOVERY_QUOTA_BYTES: u64 = 2 * 1024 * 1024 * 1024;
/// Stale `.apk` installer age threshold for Clutter & Temp (7 days).
pub const STALE_APK_AGE_SECS: i64 = 7 * 86_400;
/// Maximum activity log records retained in `policy.json`.
pub const MAX_ACTIVITY_LOG_ENTRIES: usize = 20;
/// Maximum serialized plan JSON size.
/// AIDL `String` is written as UTF-16, so a 512 KiB UTF-8 body becomes a ~1 MiB
/// parcel and `scanAndPlanJson` fails with `FAILED_TRANSACTION`. 200 KiB of
/// mostly-ASCII JSON stays near 400 KiB on the wire, under the 1 MiB limit.
pub const MAX_BINDER_JSON_BYTES: usize = 200 * 1024;

static CANCEL_FLAG: AtomicBool = AtomicBool::new(false);
static BUSY_FLAG: AtomicBool = AtomicBool::new(false);
static SCANNED_FILES: AtomicU64 = AtomicU64::new(0);
static SCANNED_BYTES: AtomicU64 = AtomicU64::new(0);
static ACTIVE_PHASE: Mutex<&'static str> = Mutex::new("idle");
static STATE_DIR_OVERRIDE: OnceLock<PathBuf> = OnceLock::new();

fn state_dir() -> PathBuf {
    STATE_DIR_OVERRIDE
        .get()
        .cloned()
        .unwrap_or_else(|| PathBuf::from(DEFAULT_STATE_DIR))
}

fn now_unix_sec() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn set_phase(phase: &'static str) {
    if let Ok(mut guard) = ACTIVE_PHASE.lock() {
        *guard = phase;
    }
}

pub fn is_cancelled() -> bool {
    CANCEL_FLAG.load(Ordering::Relaxed)
}

pub fn request_cancel() {
    CANCEL_FLAG.store(true, Ordering::SeqCst);
}

struct BusyGuard;
impl BusyGuard {
    fn acquire(phase: &'static str) -> Option<Self> {
        if BUSY_FLAG
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return None;
        }
        CANCEL_FLAG.store(false, Ordering::SeqCst);
        SCANNED_FILES.store(0, Ordering::Relaxed);
        SCANNED_BYTES.store(0, Ordering::Relaxed);
        set_phase(phase);
        Some(Self)
    }
}
impl Drop for BusyGuard {
    fn drop(&mut self) {
        set_phase("idle");
        BUSY_FLAG.store(false, Ordering::SeqCst);
    }
}

// ============================================================================
// 1. Zero-Dependency FIPS 180-4 SHA-256 Engine
// ============================================================================

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

#[derive(Clone)]
pub struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_bits: u64,
}

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256 {
    pub fn new() -> Self {
        Self {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
            ],
            buf: [0u8; 64],
            buf_len: 0,
            total_bits: 0,
        }
    }

    #[cfg(all(target_arch = "aarch64", target_feature = "sha2"))]
    fn compress_block(state: &mut [u32; 8], block: &[u8; 64]) {
        use std::arch::aarch64::{
            vaddq_u32, vld1q_u32, vld1q_u8, vreinterpretq_u32_u8, vrev32q_u8, vsha256h2q_u32,
            vsha256hq_u32, vsha256su0q_u32, vsha256su1q_u32, vst1q_u32,
        };
        // SAFETY: Compiled only when aarch64 +sha2 (ARMv8 Crypto Extensions) is enabled.
        // `state` has 8 u32s (32B), `block` has 64 u8s, and `SHA256_K` has 64 u32s.
        unsafe {
            let abcd_save = vld1q_u32(state.as_ptr());
            let efgh_save = vld1q_u32(state.as_ptr().add(4));
            let mut abcd = abcd_save;
            let mut efgh = efgh_save;

            let mut m0 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(block.as_ptr())));
            let mut m1 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(block.as_ptr().add(16))));
            let mut m2 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(block.as_ptr().add(32))));
            let mut m3 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(block.as_ptr().add(48))));

            macro_rules! sha256_round4 {
                ($k_idx:expr, $msg:expr) => {{
                    let k = vld1q_u32(SHA256_K.as_ptr().add($k_idx));
                    let t = vaddq_u32($msg, k);
                    let prev_abcd = abcd;
                    abcd = vsha256hq_u32(abcd, efgh, t);
                    efgh = vsha256h2q_u32(efgh, prev_abcd, t);
                }};
            }

            sha256_round4!(0, m0);
            sha256_round4!(4, m1);
            sha256_round4!(8, m2);
            sha256_round4!(12, m3);

            for base in [16usize, 32, 48] {
                m0 = vsha256su1q_u32(vsha256su0q_u32(m0, m1), m2, m3);
                sha256_round4!(base, m0);
                m1 = vsha256su1q_u32(vsha256su0q_u32(m1, m2), m3, m0);
                sha256_round4!(base + 4, m1);
                m2 = vsha256su1q_u32(vsha256su0q_u32(m2, m3), m0, m1);
                sha256_round4!(base + 8, m2);
                m3 = vsha256su1q_u32(vsha256su0q_u32(m3, m0), m1, m2);
                sha256_round4!(base + 12, m3);
            }

            abcd = vaddq_u32(abcd, abcd_save);
            efgh = vaddq_u32(efgh, efgh_save);
            vst1q_u32(state.as_mut_ptr(), abcd);
            vst1q_u32(state.as_mut_ptr().add(4), efgh);
        }
    }

    #[cfg(not(all(target_arch = "aarch64", target_feature = "sha2")))]
    fn compress_block(state: &mut [u32; 8], block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for (i, chunk) in block.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.total_bits = self.total_bits.wrapping_add((data.len() as u64) * 8);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                Self::compress_block(&mut self.state, &self.buf);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let block: &[u8; 64] = data[..64].try_into().unwrap();
            Self::compress_block(&mut self.state, block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    pub fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_bits;
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            self.buf[self.buf_len..64].fill(0);
            Self::compress_block(&mut self.state, &self.buf);
            self.buf.fill(0);
        } else {
            self.buf[self.buf_len..56].fill(0);
        }
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        Self::compress_block(&mut self.state, &self.buf);
        let mut out = [0u8; 32];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    pub fn digest_hex(data: &[u8]) -> String {
        let mut h = Self::new();
        h.update(data);
        hex_encode(&h.finalize())
    }
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const LUT: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(LUT[(b >> 4) as usize] as char);
        out.push(LUT[(b & 0x0f) as usize] as char);
    }
    out
}

// ============================================================================
// 1b. ARM64 NEON 16B Byte-Scanning Primitives (with scalar fallback)
// ============================================================================

#[inline]
fn simd_find_byte(haystack: &[u8], needle: u8) -> Option<usize> {
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    {
        use std::arch::aarch64::{
            vceqq_u8, vdupq_n_u8, vget_lane_u64, vld1q_u8, vreinterpret_u64_u8,
            vreinterpretq_u16_u8, vshrn_n_u16,
        };
        let len = haystack.len();
        let mut offset = 0usize;
        // SAFETY: Compiled only when aarch64 +neon is enabled; loop bounds guarantee 16B reads.
        unsafe {
            let vneedle = vdupq_n_u8(needle);
            while offset + 16 <= len {
                let chunk = vld1q_u8(haystack.as_ptr().add(offset));
                let cmp = vceqq_u8(chunk, vneedle);
                let nibbles = vshrn_n_u16::<4>(vreinterpretq_u16_u8(cmp));
                let mask = vget_lane_u64::<0>(vreinterpret_u64_u8(nibbles));
                if mask != 0 {
                    return Some(offset + (mask.trailing_zeros() as usize >> 2));
                }
                offset += 16;
            }
        }
        for (i, &b) in haystack[offset..].iter().enumerate() {
            if b == needle {
                return Some(offset + i);
            }
        }
        return None;
    }
    #[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
    {
        haystack.iter().position(|&b| b == needle)
    }
}

#[inline]
fn simd_find_packages_list_delim(haystack: &[u8]) -> Option<usize> {
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    {
        use std::arch::aarch64::{
            vceqq_u8, vdupq_n_u8, vget_lane_u64, vld1q_u8, vorrq_u8, vreinterpret_u64_u8,
            vreinterpretq_u16_u8, vshrn_n_u16,
        };
        let len = haystack.len();
        let mut offset = 0usize;
        // SAFETY: Compiled only when aarch64 +neon is enabled; loop bounds guarantee 16B reads.
        unsafe {
            let vspace = vdupq_n_u8(b' ');
            let vtab = vdupq_n_u8(b'\t');
            let vcr = vdupq_n_u8(b'\r');
            let vlf = vdupq_n_u8(b'\n');
            while offset + 16 <= len {
                let chunk = vld1q_u8(haystack.as_ptr().add(offset));
                let m1 = vorrq_u8(vceqq_u8(chunk, vspace), vceqq_u8(chunk, vtab));
                let m2 = vorrq_u8(vceqq_u8(chunk, vcr), vceqq_u8(chunk, vlf));
                let cmp = vorrq_u8(m1, m2);
                let nibbles = vshrn_n_u16::<4>(vreinterpretq_u16_u8(cmp));
                let mask = vget_lane_u64::<0>(vreinterpret_u64_u8(nibbles));
                if mask != 0 {
                    return Some(offset + (mask.trailing_zeros() as usize >> 2));
                }
                offset += 16;
            }
        }
        for (i, &b) in haystack[offset..].iter().enumerate() {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                return Some(offset + i);
            }
        }
        return None;
    }
    #[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
    {
        haystack
            .iter()
            .position(|&b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
    }
}

#[inline]
fn simd_find_json_escape_needed(haystack: &[u8]) -> Option<usize> {
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    {
        use std::arch::aarch64::{
            vceqq_u8, vcltq_u8, vdupq_n_u8, vget_lane_u64, vld1q_u8, vorrq_u8,
            vreinterpret_u64_u8, vreinterpretq_u16_u8, vshrn_n_u16,
        };
        let len = haystack.len();
        let mut offset = 0usize;
        // SAFETY: Compiled only when aarch64 +neon is enabled; loop bounds guarantee 16B reads.
        unsafe {
            let vquote = vdupq_n_u8(b'"');
            let vslash = vdupq_n_u8(b'\\');
            let vctrl = vdupq_n_u8(0x20);
            while offset + 16 <= len {
                let chunk = vld1q_u8(haystack.as_ptr().add(offset));
                let cmp = vorrq_u8(
                    vorrq_u8(vceqq_u8(chunk, vquote), vceqq_u8(chunk, vslash)),
                    vcltq_u8(chunk, vctrl),
                );
                let nibbles = vshrn_n_u16::<4>(vreinterpretq_u16_u8(cmp));
                let mask = vget_lane_u64::<0>(vreinterpret_u64_u8(nibbles));
                if mask != 0 {
                    return Some(offset + (mask.trailing_zeros() as usize >> 2));
                }
                offset += 16;
            }
        }
        for (i, &b) in haystack[offset..].iter().enumerate() {
            if b == b'"' || b == b'\\' || b < 0x20 {
                return Some(offset + i);
            }
        }
        return None;
    }
    #[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
    {
        haystack
            .iter()
            .position(|&b| b == b'"' || b == b'\\' || b < 0x20)
    }
}

#[inline]
fn simd_find_json_quote_or_backslash(haystack: &[u8]) -> Option<usize> {
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    {
        use std::arch::aarch64::{
            vceqq_u8, vdupq_n_u8, vget_lane_u64, vld1q_u8, vorrq_u8, vreinterpret_u64_u8,
            vreinterpretq_u16_u8, vshrn_n_u16,
        };
        let len = haystack.len();
        let mut offset = 0usize;
        // SAFETY: Compiled only when aarch64 +neon is enabled; loop bounds guarantee 16B reads.
        unsafe {
            let vquote = vdupq_n_u8(b'"');
            let vslash = vdupq_n_u8(b'\\');
            while offset + 16 <= len {
                let chunk = vld1q_u8(haystack.as_ptr().add(offset));
                let cmp = vorrq_u8(vceqq_u8(chunk, vquote), vceqq_u8(chunk, vslash));
                let nibbles = vshrn_n_u16::<4>(vreinterpretq_u16_u8(cmp));
                let mask = vget_lane_u64::<0>(vreinterpret_u64_u8(nibbles));
                if mask != 0 {
                    return Some(offset + (mask.trailing_zeros() as usize >> 2));
                }
                offset += 16;
            }
        }
        for (i, &b) in haystack[offset..].iter().enumerate() {
            if b == b'"' || b == b'\\' {
                return Some(offset + i);
            }
        }
        return None;
    }
    #[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
    {
        haystack.iter().position(|&b| b == b'"' || b == b'\\')
    }
}

// ============================================================================
// 2. Descriptor-Validated POSIX `*at` Filesystem Safety Layer
// ============================================================================

#[cfg(any(target_arch = "aarch64", target_arch = "arm"))]
const O_DIRECTORY_FLAG: c_int = 0o40000;
#[cfg(any(target_arch = "aarch64", target_arch = "arm"))]
const O_NOFOLLOW_FLAG: c_int = 0o100000;

#[cfg(not(any(target_arch = "aarch64", target_arch = "arm")))]
const O_DIRECTORY_FLAG: c_int = 0o200000;
#[cfg(not(any(target_arch = "aarch64", target_arch = "arm")))]
const O_NOFOLLOW_FLAG: c_int = 0o400000;

const O_RDONLY_FLAG: c_int = 0;
const O_CLOEXEC_FLAG: c_int = 0o2000000;
const AT_FDCWD_FD: c_int = -100;
const AT_REMOVEDIR_FLAG: c_int = 0x200;

extern "C" {
    fn openat(dirfd: c_int, pathname: *const c_char, flags: c_int, ...) -> c_int;
    fn unlinkat(dirfd: c_int, pathname: *const c_char, flags: c_int) -> c_int;
    fn renameat(
        olddirfd: c_int,
        oldpath: *const c_char,
        newdirfd: c_int,
        newpath: *const c_char,
    ) -> c_int;
    fn chown(pathname: *const c_char, owner: u32, group: u32) -> c_int;
    fn close(fd: c_int) -> c_int;
}

struct OwnedDirFd(c_int);
impl OwnedDirFd {
    fn open_root(path: &Path) -> Result<Self, String> {
        let c_path = CString::new(path.as_os_str().as_bytes())
            .map_err(|_| "path contains interior NUL".to_string())?;
        let flags = O_RDONLY_FLAG | O_DIRECTORY_FLAG | O_NOFOLLOW_FLAG | O_CLOEXEC_FLAG;
        let fd = unsafe { openat(AT_FDCWD_FD, c_path.as_ptr(), flags) };
        if fd < 0 {
            return Err(format!("openat root {:?} failed", path));
        }
        Ok(Self(fd))
    }

    fn open_child_dir(&self, name: &OsStr) -> Result<Self, String> {
        let bytes = name.as_bytes();
        if bytes.is_empty() || bytes == b"." || bytes == b".." || bytes.contains(&b'/') {
            return Err("invalid directory segment".to_string());
        }
        let c_name = CString::new(bytes).map_err(|_| "segment contains NUL".to_string())?;
        let flags = O_RDONLY_FLAG | O_DIRECTORY_FLAG | O_NOFOLLOW_FLAG | O_CLOEXEC_FLAG;
        let fd = unsafe { openat(self.0, c_name.as_ptr(), flags) };
        if fd < 0 {
            return Err(format!("openat child {:?} failed", name));
        }
        Ok(Self(fd))
    }

    fn unlink_child(&self, name: &OsStr, is_dir: bool) -> Result<(), String> {
        let bytes = name.as_bytes();
        if bytes.is_empty() || bytes == b"." || bytes == b".." || bytes.contains(&b'/') {
            return Err("invalid unlink segment".to_string());
        }
        let c_name = CString::new(bytes).map_err(|_| "segment contains NUL".to_string())?;
        let flags = if is_dir { AT_REMOVEDIR_FLAG } else { 0 };
        let rc = unsafe { unlinkat(self.0, c_name.as_ptr(), flags) };
        if rc != 0 {
            return Err(format!(
                "unlinkat {:?} failed: {}",
                name,
                std::io::Error::last_os_error()
            ));
        }
        Ok(())
    }

    fn rename_child_to(&self, name: &OsStr, dst_dir: &OwnedDirFd, dst_name: &OsStr) -> Result<(), String> {
        let src_bytes = name.as_bytes();
        let dst_bytes = dst_name.as_bytes();
        if src_bytes.is_empty()
            || src_bytes == b"."
            || src_bytes == b".."
            || src_bytes.contains(&b'/')
            || dst_bytes.is_empty()
            || dst_bytes == b"."
            || dst_bytes == b".."
            || dst_bytes.contains(&b'/')
        {
            return Err("invalid renameat segment".to_string());
        }
        let c_src = CString::new(src_bytes).map_err(|_| "src segment contains NUL".to_string())?;
        let c_dst = CString::new(dst_bytes).map_err(|_| "dst segment contains NUL".to_string())?;
        let rc = unsafe { renameat(self.0, c_src.as_ptr(), dst_dir.0, c_dst.as_ptr()) };
        if rc != 0 {
            return Err(format!(
                "renameat {:?} -> {:?} failed: {}",
                name,
                dst_name,
                std::io::Error::last_os_error()
            ));
        }
        Ok(())
    }
}
impl Drop for OwnedDirFd {
    fn drop(&mut self) {
        if self.0 >= 0 {
            unsafe {
                let _ = close(self.0);
            }
        }
    }
}

/// Hard read-only and critical security paths that Resik must NEVER mutate.
const FORBIDDEN_PREFIXES: &[&str] = &[
    "/system",
    "/system_ext",
    "/product",
    "/vendor",
    "/odm",
    "/apex",
    "/proc",
    "/sys",
    "/dev",
    "/efs",
    "/persist",
    "/metadata",
    "/data/system/packages.xml",
    "/data/system/packages.list",
    "/data/system/users",
    "/data/system/resik",
    "/data/misc/vold",
    "/data/misc/keystore",
    "/data/misc/yasvara_root",
    "/data/misc/yasvara_attest",
    "/data/adb",
];

/// Validates that `path` is normalized, free of `..` traversal components,
/// not inside any forbidden read-only/security partition, and not a Padat staging temp.
pub fn is_forbidden_or_unsafe_path(path: &Path) -> bool {
    if !path.is_absolute() {
        return true;
    }
    for comp in path.components() {
        if matches!(comp, Component::ParentDir | Component::CurDir) {
            return true;
        }
    }
    let s = path.to_string_lossy();
    if matches!(
        s.as_ref(),
        "/" | "/data" | "/data/data" | "/data/media" | "/data/media/0" | "/storage"
    ) {
        return true;
    }
    if s.contains(".padat.tmp.") {
        return true;
    }
    for &prefix in FORBIDDEN_PREFIXES {
        if s == prefix || (s.starts_with(prefix) && s.as_bytes().get(prefix.len()) == Some(&b'/')) {
            return true;
        }
    }
    false
}

/// Walks from `/` to `target`'s parent directory using strictly
/// `openat(..., O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)` so no intermediate
/// component can be swapped for a symlink during deletion (zero TOCTOU path traversal).
fn open_parent_descriptor_nofol(target: &Path) -> Result<(OwnedDirFd, &OsStr), String> {
    if is_forbidden_or_unsafe_path(target) {
        return Err(format!("forbidden target path: {}", target.display()));
    }
    let parent = target
        .parent()
        .ok_or_else(|| "target has no parent directory".to_string())?;
    let file_name = target
        .file_name()
        .ok_or_else(|| "target has no file name".to_string())?;

    // Walk only the parent. Targets under `/data` are opened at `/data` itself:
    // opening `/` needs `rootfs:dir read`, which `resikd` does not have, so every
    // unlink/rename was failing and Laras reported 0 bytes freed.
    let mut segs: Vec<&OsStr> = Vec::new();
    for comp in parent.components() {
        match comp {
            Component::RootDir => {}
            Component::Normal(seg) => segs.push(seg),
            _ => return Err("non-canonical path component rejected".to_string()),
        }
    }
    let mut cur = if segs.first().and_then(|s| s.to_str()) == Some("data") {
        segs.remove(0);
        OwnedDirFd::open_root(Path::new("/data"))?
    } else {
        OwnedDirFd::open_root(Path::new("/"))?
    };
    for seg in segs {
        cur = cur.open_child_dir(seg)?;
    }
    Ok((cur, file_name))
}

// ============================================================================
// 3. Resik Domain Models: Categories, Rules, Policy, Protected List & Activity Log
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CleanupCategory {
    AppCache,
    OrphanedData,
    ClutterAndTemp,
    ExactDuplicate,
    CustomRule,
}

impl CleanupCategory {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::AppCache => "APP_CACHE",
            Self::OrphanedData => "ORPHANED_DATA",
            Self::ClutterAndTemp => "CLUTTER_TEMP",
            Self::ExactDuplicate => "EXACT_DUPLICATE",
            Self::CustomRule => "CUSTOM_RULE",
        }
    }

    pub fn from_code(s: &str) -> Self {
        match s {
            "ORPHANED_DATA" => Self::OrphanedData,
            "CLUTTER_TEMP" => Self::ClutterAndTemp,
            "EXACT_DUPLICATE" => Self::ExactDuplicate,
            "CUSTOM_RULE" => Self::CustomRule,
            _ => Self::AppCache,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RiskTier {
    Safe,
    Review,
}

impl RiskTier {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Safe => "SAFE",
            Self::Review => "REVIEW",
        }
    }

    pub fn from_code(s: &str) -> Self {
        match s {
            "REVIEW" => Self::Review,
            _ => Self::Safe,
        }
    }
}

#[derive(Clone, Debug)]
pub struct CustomRule {
    pub id: String,
    pub label: String,
    pub enabled: bool,
    pub root_scope: String,
    pub required_segment: String,
    pub extension: String,
    pub min_age_secs: i64,
    pub min_size_bytes: u64,
}

impl CustomRule {
    /// Deterministic, non-greedy custom rule evaluation.
    /// Rejects rules omitting both `required_segment` and `extension` or containing `*` wildcards.
    pub fn matches(&self, path: &Path, size: u64, mtime_sec: i64, now_sec: i64) -> bool {
        if !self.enabled {
            return false;
        }
        if self.required_segment.trim().is_empty() && self.extension.trim().is_empty() {
            return false;
        }
        if self.required_segment.contains('*')
            || self.extension.contains('*')
            || self.root_scope.contains('*')
        {
            return false;
        }
        let path_str = path.to_string_lossy();
        if !self.root_scope.is_empty() && !path_str.starts_with(&self.root_scope) {
            return false;
        }
        if size < self.min_size_bytes {
            return false;
        }
        if self.min_age_secs > 0 && (now_sec - mtime_sec) < self.min_age_secs {
            return false;
        }
        if !self.required_segment.is_empty() {
            let seg_ok = path.components().any(|c| {
                matches!(
                    c,
                    Component::Normal(s) if s.to_string_lossy().eq_ignore_ascii_case(&self.required_segment)
                )
            });
            if !seg_ok {
                return false;
            }
        }
        if !self.extension.is_empty() {
            let ext_clean = self.extension.trim_start_matches('.');
            let ext_ok = path
                .extension()
                .map(|e| e.to_string_lossy().eq_ignore_ascii_case(ext_clean))
                .unwrap_or(false);
            if !ext_ok {
                return false;
            }
        }
        true
    }
}

#[derive(Clone, Debug)]
pub struct ActivityEntry {
    pub ts_epoch: i64,
    pub freed_bytes: u64,
    pub deleted_count: u64,
    pub quarantined_count: u64,
    pub dry_run: bool,
}

#[derive(Clone, Debug)]
pub struct ResikPolicy {
    pub app_cache_enabled: bool,
    pub orphaned_data_enabled: bool,
    pub clutter_enabled: bool,
    pub clutter_empty_folders: bool,
    pub clutter_stale_apks: bool,
    pub exact_duplicates_enabled: bool,
    pub include_running_apps: bool,
    pub min_cache_age_secs: i64,
    pub min_dup_size_bytes: u64,
    pub recovery_bin_enabled: bool,
    pub recovery_retention_days: u32,
    pub recovery_quota_bytes: u64,
    pub auto_clean_enabled: bool,
    pub auto_clean_interval_hours: u32,
    pub protected_packages: Vec<String>,
    pub protected_paths: Vec<String>,
    pub protected_segments: Vec<String>,
    pub custom_rules: Vec<CustomRule>,
    pub activity_log: Vec<ActivityEntry>,
    pub total_freed_bytes: u64,
    pub last_scan_epoch: i64,
    pub last_clean_epoch: i64,
}

impl Default for ResikPolicy {
    fn default() -> Self {
        Self {
            app_cache_enabled: true,
            orphaned_data_enabled: true,
            clutter_enabled: true,
            clutter_empty_folders: true,
            clutter_stale_apks: true,
            exact_duplicates_enabled: true,
            include_running_apps: false,
            min_cache_age_secs: 3600,
            min_dup_size_bytes: DEFAULT_MIN_DUP_SIZE,
            recovery_bin_enabled: true,
            recovery_retention_days: DEFAULT_RECOVERY_RETENTION_DAYS,
            recovery_quota_bytes: DEFAULT_RECOVERY_QUOTA_BYTES,
            auto_clean_enabled: false,
            auto_clean_interval_hours: 168,
            protected_packages: Vec::new(),
            protected_paths: vec![
                "/data/media/0/DCIM".to_string(),
                "/data/media/0/Documents".to_string(),
            ],
            protected_segments: vec![
                ".nomedia".to_string(),
                "backup".to_string(),
                "backups".to_string(),
            ],
            custom_rules: Vec::new(),
            activity_log: Vec::new(),
            total_freed_bytes: 0,
            last_scan_epoch: 0,
            last_clean_epoch: 0,
        }
    }
}

impl ResikPolicy {
    pub fn is_path_protected(&self, path: &Path, package_opt: Option<&str>) -> bool {
        if let Some(pkg) = package_opt {
            if self.protected_packages.iter().any(|p| p == pkg) {
                return true;
            }
        }
        let path_str = path.to_string_lossy();
        for ex_path in &self.protected_paths {
            if !ex_path.is_empty()
                && (path_str == ex_path.as_str()
                    || (path_str.starts_with(ex_path.as_str())
                        && path_str.as_bytes().get(ex_path.len()) == Some(&b'/')))
            {
                return true;
            }
        }
        for comp in path.components() {
            if let Component::Normal(seg) = comp {
                let seg_str = seg.to_string_lossy();
                if self
                    .protected_segments
                    .iter()
                    .any(|s| !s.is_empty() && seg_str.eq_ignore_ascii_case(s))
                {
                    return true;
                }
            }
        }
        false
    }
}

#[derive(Clone, Debug, Default)]
pub struct PackageContext {
    pub installed_packages: HashSet<String>,
    pub running_packages: HashSet<String>,
    pub protected_packages: HashSet<String>,
    pub scan_roots: Vec<PathBuf>,
}

#[derive(Clone, Debug)]
pub struct PlanItem {
    pub id: String,
    pub path: PathBuf,
    pub category: CleanupCategory,
    pub package_name: String,
    pub reason: String,
    pub risk: RiskTier,
    pub dev: u64,
    pub ino: u64,
    pub size_bytes: u64,
    pub physical_bytes: u64,
    pub mtime_sec: i64,
    pub is_dir: bool,
    pub keeper_path: String,
}

impl PlanItem {
    pub fn token_string(&self) -> String {
        format!(
            "{}|{}|{}|{}|{}|{}|{}",
            self.id,
            self.path.to_string_lossy(),
            self.dev,
            self.ino,
            self.size_bytes,
            self.mtime_sec,
            self.category.as_str()
        )
    }
}

#[derive(Clone, Debug)]
pub struct CleanupPlan {
    pub created_epoch: i64,
    pub plan_digest: String,
    pub scanned_files: u64,
    pub scanned_bytes: u64,
    pub inaccessible_dirs: u64,
    pub duration_ms: u64,
    pub items: Vec<PlanItem>,
}

impl CleanupPlan {
    pub fn compute_digest(items: &[PlanItem]) -> String {
        let mut hasher = Sha256::new();
        for item in items {
            hasher.update(item.token_string().as_bytes());
            hasher.update(b"\n");
        }
        hex_encode(&hasher.finalize())
    }
}

// ============================================================================
// 4. Authoritative Package & Orphaned Data Verification (`/data/system/packages.xml`)
// ============================================================================

/// Parses Android 17 plain-text `/data/system/packages.list` (first column per line).
/// Unlike `/data/system/packages.xml` (which uses binary ABX format on Android 12–17),
/// `packages.list` is guaranteed UTF-8 plain text and accessible via `packages_list_file`.
pub fn load_system_packages_list_set(packages_list_path: &Path) -> HashSet<String> {
    let mut out = HashSet::new();
    let Ok(bytes) = fs::read(packages_list_path) else {
        return out;
    };
    let mut pos = 0usize;
    let len = bytes.len();
    while pos < len {
        let line_end = match simd_find_byte(&bytes[pos..], b'\n') {
            Some(rel) => pos + rel,
            None => len,
        };
        let mut line = &bytes[pos..line_end];
        pos = if line_end < len { line_end + 1 } else { len };

        while let Some(&b) = line.first() {
            if b.is_ascii_whitespace() {
                line = &line[1..];
            } else {
                break;
            }
        }
        if line.is_empty() {
            continue;
        }
        let col_end = simd_find_packages_list_delim(line).unwrap_or(line.len());
        if let Ok(pkg) = std::str::from_utf8(&line[..col_end]) {
            if is_valid_android_package_name(pkg) {
                out.insert(pkg.to_string());
            }
        }
    }
    out
}

pub fn load_system_packages_xml_set(packages_xml_path: &Path) -> HashSet<String> {
    let mut out = HashSet::new();
    let Ok(content) = fs::read_to_string(packages_xml_path) else {
        return out;
    };
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("<package ") || trimmed.starts_with("<updated-package ") {
            if let Some(pos) = trimmed.find("name=\"") {
                let rest = &trimmed[pos + 6..];
                if let Some(end) = rest.find('"') {
                    let pkg = &rest[..end];
                    if is_valid_android_package_name(pkg) {
                        out.insert(pkg.to_string());
                    }
                }
            }
        }
    }
    out
}

/// Strict reverse-DNS Android package identifier validator.
/// Rejects generic single-word folder names (`apk`, `fonts`, `backups`, `media`) so user
/// folders are NEVER mistaken for Orphaned Data.
pub fn is_valid_android_package_name(candidate: &str) -> bool {
    if candidate.len() < 5 || candidate.len() > 180 {
        return false;
    }
    const VALID_TLDS: &[&str] = &[
        "com", "org", "net", "io", "in", "id", "eu", "de", "jp", "kr", "cn", "ru", "uk", "edu",
        "gov", "mil", "int", "app", "dev", "me", "co", "tv", "fm", "ai", "xyz", "tech", "info",
        "biz", "name", "pro", "mobi", "asia", "tel", "aero", "coop", "museum", "yasvara", "android",
    ];
    let mut seg_count = 0usize;
    let mut first_is_valid_tld = false;
    for seg in candidate.split('.') {
        if seg.is_empty() {
            return false;
        }
        let b0 = seg.as_bytes()[0];
        if !b0.is_ascii_alphabetic() {
            return false;
        }
        if !seg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            return false;
        }
        if seg_count == 0 {
            first_is_valid_tld = VALID_TLDS.contains(&seg);
        }
        seg_count += 1;
    }
    if seg_count < 2 {
        return false;
    }
    if !first_is_valid_tld && seg_count < 3 {
        return false;
    }
    true
}

// ============================================================================
// 5. Exact Duplicates — 5-Stage Zero-RAM-Bloat Pipeline
// ============================================================================

fn compute_partial_16k_fingerprint(path: &Path, size: u64) -> Result<[u8; 32], std::io::Error> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    hasher.update(&size.to_le_bytes());
    if size <= 16 * 1024 {
        let mut buf = Vec::with_capacity(size as usize);
        file.take(16 * 1024).read_to_end(&mut buf)?;
        hasher.update(&buf);
        return Ok(hasher.finalize());
    }
    let mut buf = [0u8; 8192];
    file.read_exact(&mut buf[..4096])?;
    hasher.update(&buf[..4096]);

    let mid_offset = (size / 2).saturating_sub(4096);
    file.seek(SeekFrom::Start(mid_offset))?;
    file.read_exact(&mut buf[..8192])?;
    hasher.update(&buf[..8192]);

    let tail_offset = size.saturating_sub(4096);
    file.seek(SeekFrom::Start(tail_offset))?;
    file.read_exact(&mut buf[..4096])?;
    hasher.update(&buf[..4096]);
    Ok(hasher.finalize())
}

fn compute_full_sha256(path: &Path) -> Result<[u8; 32], std::io::Error> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65536];
    loop {
        if is_cancelled() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Interrupted,
                "cancelled",
            ));
        }
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize())
}

/// Stage 5 mandatory 64 KiB chunked byte-for-byte equality verification.
pub fn verify_files_byte_equal(path_a: &Path, path_b: &Path) -> Result<bool, std::io::Error> {
    let mut fa = File::open(path_a)?;
    let mut fb = File::open(path_b)?;
    let mut buf_a = [0u8; 65536];
    let mut buf_b = [0u8; 65536];
    loop {
        if is_cancelled() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Interrupted,
                "cancelled",
            ));
        }
        let na = read_chunk_full(&mut fa, &mut buf_a)?;
        let nb = read_chunk_full(&mut fb, &mut buf_b)?;
        if na != nb {
            return Ok(false);
        }
        if na == 0 {
            return Ok(true);
        }
        if buf_a[..na] != buf_b[..nb] {
            return Ok(false);
        }
    }
}

fn read_chunk_full(file: &mut File, buf: &mut [u8]) -> Result<usize, std::io::Error> {
    let mut total = 0;
    while total < buf.len() {
        match file.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(total)
}

#[derive(Clone, Debug)]
struct FileRecord {
    path: PathBuf,
    dev: u64,
    ino: u64,
    size: u64,
    physical: u64,
    mtime_sec: i64,
}

fn keeper_rank(rec: &FileRecord) -> (u8, usize, i64, String) {
    let s = rec.path.to_string_lossy();
    let folder_tier = if s.contains("/DCIM/") || s.contains("/Pictures/") || s.contains("/Documents/") {
        0u8
    } else if s.contains("/Download/") || s.contains("/Downloads/") {
        2u8
    } else {
        1u8
    };
    (folder_tier, rec.path.components().count(), rec.mtime_sec, s.into_owned())
}

// ============================================================================
// 6. Single-Pass Unified VFS Scanner, Classifiers & Storage Breakdown
// ============================================================================

#[derive(Clone, Debug, Default)]
pub struct StorageBreakdown {
    pub total_measured_bytes: u64,
    pub total_physical_bytes: u64,
    pub app_cache_bytes: u64,
    pub media_bytes: u64,
    pub archive_apk_bytes: u64,
    pub document_bytes: u64,
    pub other_bytes: u64,
    pub scanned_files: u64,
    pub scanned_dirs: u64,
    pub inaccessible_dirs: u64,
    pub large_files: Vec<(PathBuf, u64, i64)>,
    pub dir_rollups: Vec<(PathBuf, u64)>,
    pub app_rollups: Vec<(String, u64)>,
}

/// Game install data. Deleting these does not free a disposable cache: `il2cpp`
/// metadata is required to launch the game, and `UnityCache` is downloaded
/// asset content the game would have to fetch again.
fn is_shader_cache_dir(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "unityvulkanshadercache" | "vulkanprogrambinarycache" | "unityshadercache"
    )
}

fn is_protected_game_data(path: &Path) -> bool {
    let text = path.to_string_lossy();
    let lower = text.to_ascii_lowercase();
    lower.contains("/il2cpp/")
        || lower.contains("/unitycache/")
        || lower.ends_with("/global-metadata.dat")
        || lower.ends_with("/startup-metadata.dat")
}

fn cache_rollup_root(path: &Path) -> Option<PathBuf> {
    let mut root = PathBuf::new();
    let mut found = false;
    for comp in path.components() {
        root.push(comp);
        if let Component::Normal(seg) = comp {
            let name = seg.to_string_lossy();
            if name == "code_cache" || is_shader_cache_dir(&name) {
                found = true;
                break;
            }
        }
    }
    if found { Some(root) } else { None }
}

/// Collapse many small files under `code_cache` or a GPU shader cache into one
/// directory item so they survive the binder size cap and can be removed together.
fn rollup_named_cache_dirs(items: &mut Vec<PlanItem>) {
    let mut groups: HashMap<PathBuf, Vec<usize>> = HashMap::new();
    for (idx, item) in items.iter().enumerate() {
        if item.is_dir {
            continue;
        }
        if let Some(root) = cache_rollup_root(&item.path) {
            groups.entry(root).or_default().push(idx);
        }
    }
    let mut drop_idx: Vec<usize> = Vec::new();
    let mut additions: Vec<PlanItem> = Vec::new();
    for (root, idxs) in groups {
        if idxs.len() < 3 {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&root) else {
            continue;
        };
        if !meta.is_dir() || meta.file_type().is_symlink() {
            continue;
        }
        let size: u64 = idxs.iter().map(|i| items[*i].size_bytes).sum();
        let phys: u64 = idxs.iter().map(|i| items[*i].physical_bytes).sum();
        if size < 8 * 1024 * 1024 {
            continue;
        }
        let sample = &items[idxs[0]];
        let shader = cache_rollup_root(&sample.path)
            .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
            .map(|n| is_shader_cache_dir(&n) || n == "code_cache")
            .unwrap_or(false);
        additions.push(PlanItem {
            id: format!("dir_{:x}_{:x}", meta.dev(), meta.ino()),
            path: root,
            category: sample.category.clone(),
            package_name: sample.package_name.clone(),
            reason: if shader {
                "GPU shader or code cache for this app. Rebuilt the next time the app runs."
                    .to_string()
            } else {
                sample.reason.clone()
            },
            risk: RiskTier::Review,
            dev: meta.dev(),
            ino: meta.ino(),
            size_bytes: size,
            physical_bytes: phys,
            mtime_sec: meta.mtime(),
            is_dir: true,
            keeper_path: String::new(),
        });
        drop_idx.extend(idxs);
    }
    drop_idx.sort_unstable();
    drop_idx.dedup();
    for idx in drop_idx.into_iter().rev() {
        items.remove(idx);
    }
    items.extend(additions);
}

fn push_dir_cleanup(
    items: &mut Vec<PlanItem>,
    path: &Path,
    reason: &str,
    risk: RiskTier,
    min_bytes: u64,
) {
    if is_protected_game_data(path) || is_forbidden_or_unsafe_path(path) {
        return;
    }
    let Ok(meta) = fs::symlink_metadata(path) else {
        return;
    };
    if !meta.is_dir() || meta.file_type().is_symlink() {
        return;
    }
    let (size, phys) = compute_subtree_size(path, meta.dev());
    if size < min_bytes {
        return;
    }
    items.push(PlanItem {
        id: format!("dir_{:x}_{:x}", meta.dev(), meta.ino()),
        path: path.to_path_buf(),
        category: CleanupCategory::ClutterAndTemp,
        package_name: String::new(),
        reason: reason.to_string(),
        risk,
        dev: meta.dev(),
        ino: meta.ino(),
        size_bytes: size,
        physical_bytes: phys,
        mtime_sec: meta.mtime(),
        is_dir: true,
        keeper_path: String::new(),
    });
}

fn append_system_cleanup_items(items: &mut Vec<PlanItem>) {
    for (path, reason, risk, min_bytes) in [
        (
            "/data/media/0/.trash-storage",
            "Files already moved to the download recycle bin",
            RiskTier::Safe,
            1024 * 1024,
        ),
        (
            "/data/vendor/camera/offlinelog",
            "Camera offline logs (CamX). Safe to remove.",
            RiskTier::Safe,
            1024 * 1024,
        ),
        (
            "/data/anr",
            "ANR traces from apps that stopped responding",
            RiskTier::Safe,
            1024 * 1024,
        ),
        (
            "/data/tombstones",
            "Native crash tombstones",
            RiskTier::Safe,
            1024 * 1024,
        ),
        (
            "/data/system/package_cache",
            "Package installer cache",
            RiskTier::Safe,
            1024 * 1024,
        ),
        (
            "/data/misc/perfetto-traces",
            "Perfetto traces from profiling sessions",
            RiskTier::Review,
            1024 * 1024,
        ),
    ] {
        push_dir_cleanup(items, Path::new(path), reason, risk, min_bytes);
    }

    let tmp = Path::new("/data/local/tmp");
    let Ok(rd) = fs::read_dir(tmp) else {
        return;
    };
    for ent in rd.flatten() {
        let path = ent.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            push_dir_cleanup(
                items,
                &path,
                "Work leftover under /data/local/tmp",
                RiskTier::Review,
                8 * 1024 * 1024,
            );
        } else if meta.is_file() && meta.size() >= 20 * 1024 * 1024 {
            items.push(PlanItem {
                id: format!("tmp_{:x}_{:x}", meta.dev(), meta.ino()),
                path,
                category: CleanupCategory::ClutterAndTemp,
                package_name: String::new(),
                reason: "Work leftover file under /data/local/tmp".to_string(),
                risk: RiskTier::Review,
                dev: meta.dev(),
                ino: meta.ino(),
                size_bytes: meta.size(),
                physical_bytes: meta.blocks().saturating_mul(512),
                mtime_sec: meta.mtime(),
                is_dir: false,
                keeper_path: String::new(),
            });
        }
    }
}

fn classify_app_cache_subpath(rel_components: &[String]) -> Option<&'static str> {
    if rel_components.is_empty() {
        return None;
    }
    if rel_components.iter().any(|c| {
        let name = c.to_ascii_lowercase();
        name == "il2cpp"
            || name == "unitycache"
            || name == "global-metadata.dat"
            || name == "startup-metadata.dat"
    }) {
        return None;
    }
    if rel_components.iter().any(|c| is_shader_cache_dir(c)) {
        return Some("GPU shader cache, rebuilt on next launch");
    }
    let first = rel_components[0].as_str();
    if matches!(
        first,
        "databases" | "shared_prefs" | "files" | "app_sslcache" | "no_backup" | "lib"
    ) {
        if first == "files" && rel_components.len() >= 2 {
            let second = rel_components[1].as_str();
            if matches!(
                second,
                ".cache"
                    | "cache"
                    | "Cache"
                    | "image_manager_disk_cache"
                    | "exoplayer_cache"
                    | "anr"
                    | "tombstones"
            ) {
                return Some("Expendable engine/media/runtime cache inside files/");
            }
        }
        return None;
    }
    match first {
        "cache" => Some("Application temporary cache (cache/)"),
        "code_cache" => Some("Compiled shader and bytecode cache (code_cache/)"),
        "app_webview" if rel_components.len() >= 2 => {
            let second = rel_components[1].as_str();
            if matches!(second, "Cache" | "GPUCache" | "Code Cache" | "GrShaderCache") {
                Some("WebView HTTP/GPU shader cache")
            } else if second == "Default" && rel_components.len() >= 3 {
                let third = rel_components[2].as_str();
                if matches!(third, "Cache" | "GPUCache" | "Code Cache" | "GrShaderCache") {
                    Some("Chromium WebView Default profile cache")
                } else {
                    None
                }
            } else {
                None
            }
        }
        "app_textures" | "app_cacerts" => Some("Transient texture/certificate cache"),
        _ => None,
    }
}

fn parse_app_container_path(path: &Path) -> Option<(&'static str, String, PathBuf, Vec<String>)> {
    let comps: Vec<String> = path
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect();

    for i in 0..comps.len() {
        if comps[i] == "Android" && i + 2 < comps.len() {
            let kind = comps[i + 1].as_str();
            if matches!(kind, "data" | "obb" | "media") {
                let pkg = &comps[i + 2];
                if is_valid_android_package_name(pkg) {
                    let mut root = PathBuf::from("/");
                    for c in &comps[..=i + 2] {
                        root.push(c);
                    }
                    let label = match kind {
                        "data" => "EXTERNAL_ANDROID_DATA",
                        "obb" => "EXTERNAL_ANDROID_OBB",
                        _ => "EXTERNAL_ANDROID_MEDIA",
                    };
                    return Some((label, pkg.clone(), root, comps[i + 3..].to_vec()));
                }
            }
        }
        if i == 0 && comps[0] == "data" && comps.get(1).map(String::as_str) == Some("data") && comps.len() >= 3 {
            let pkg = &comps[2];
            if is_valid_android_package_name(pkg) {
                let mut root = PathBuf::from("/data/data");
                root.push(pkg);
                return Some(("INTERNAL_DATA", pkg.clone(), root, comps[3..].to_vec()));
            }
        }
        if i == 0
            && comps[0] == "data"
            && matches!(comps.get(1).map(String::as_str), Some("user" | "user_de"))
            && comps.len() >= 4
        {
            let pkg = &comps[3];
            if is_valid_android_package_name(pkg) {
                let mut root = PathBuf::from("/data");
                root.push(&comps[1]);
                root.push(&comps[2]);
                root.push(pkg);
                return Some(("INTERNAL_USER_DATA", pkg.clone(), root, comps[4..].to_vec()));
            }
        }
    }
    None
}

fn classify_clutter_file(
    path: &Path,
    size: u64,
    mtime_sec: i64,
    now_sec: i64,
    stale_apks_enabled: bool,
) -> Option<(&'static str, RiskTier)> {
    let path_str = path.to_string_lossy();
    if path_str.contains("/.resik_recovery") {
        return None;
    }
    // Files already in a recycle bin are reported as one directory item, not individually.
    if path_str.contains("/.trash-storage/")
        || path_str.contains("/.Trash/")
        || path_str.contains("/.trash/")
    {
        return None;
    }
    for comp in path.components() {
        if let Component::Normal(seg) = comp {
            let s = seg.to_string_lossy();
            if s == ".thumbnails" || s == "LOST.DIR" {
                return Some((
                    "Regenerable media thumbnail cache or LOST.DIR recovery fragment",
                    RiskTier::Safe,
                ));
            }
        }
    }
    let name = path.file_name()?.to_string_lossy();
    let lower = name.to_ascii_lowercase();
    if lower.ends_with(".tmp") || lower.ends_with(".temp") || lower.starts_with(".pending-") {
        if now_sec - mtime_sec >= 3600 {
            return Some((
                "Stale temporary or abandoned pending file (>1h old)",
                RiskTier::Safe,
            ));
        }
    }
    if (lower.ends_with(".crdownload") || lower.ends_with(".part")) && (now_sec - mtime_sec >= 86400) {
        return Some((
            "Abandoned partial download (>24h old)",
            RiskTier::Safe,
        ));
    }
    if (lower.ends_with(".log") || lower.ends_with(".log.old") || lower.ends_with(".dmp"))
        && (now_sec - mtime_sec >= 86400 || size > 4 * 1024 * 1024)
    {
        return Some(("Diagnostic log or crash dump archive", RiskTier::Safe));
    }
    if stale_apks_enabled
        && (lower.ends_with(".apk") || lower.ends_with(".apks") || lower.ends_with(".xapk"))
        && (path_str.contains("/Download/") || path_str.contains("/Downloads/"))
        && (now_sec - mtime_sec >= STALE_APK_AGE_SECS)
    {
        return Some((
            "Stale APK installer package in Downloads (>7 days old)",
            RiskTier::Review,
        ));
    }
    None
}

pub fn run_unified_scan_and_plan(
    policy: &ResikPolicy,
    ctx: &PackageContext,
) -> (CleanupPlan, StorageBreakdown) {
    let start = std::time::Instant::now();
    let now_sec = now_unix_sec();
    let mut all_installed = ctx.installed_packages.clone();
    for sys_pkg in load_system_packages_list_set(Path::new("/data/system/packages.list")) {
        all_installed.insert(sys_pkg);
    }
    for sys_pkg in load_system_packages_xml_set(Path::new("/data/system/packages.xml")) {
        all_installed.insert(sys_pkg);
    }

    let roots: Vec<PathBuf> = if !ctx.scan_roots.is_empty() {
        ctx.scan_roots.clone()
    } else {
        vec![
            PathBuf::from("/data/media/0"),
            PathBuf::from("/data/data"),
            PathBuf::from("/data/user_de/0"),
        ]
    };
    let root_set: HashSet<PathBuf> = roots.iter().cloned().collect();

    let mut visited_dirs: HashSet<(u64, u64)> = HashSet::new();
    let mut counted_inodes: HashSet<(u64, u64)> = HashSet::new();
    let mut orphan_roots_emitted: HashSet<PathBuf> = HashSet::new();
    let mut items: Vec<PlanItem> = Vec::new();
    let mut dup_candidates: BTreeMap<u64, Vec<FileRecord>> = BTreeMap::new();
    let mut breakdown = StorageBreakdown::default();
    let mut dir_sizes: HashMap<PathBuf, u64> = HashMap::new();
    let mut app_sizes: HashMap<String, u64> = HashMap::new();

    set_phase("scanning");
    for root in &roots {
        let Ok(root_meta) = fs::symlink_metadata(root) else {
            continue;
        };
        if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
            continue;
        }
        let root_dev = root_meta.dev();
        let mut stack: Vec<PathBuf> = vec![root.clone()];

        while let Some(dir_path) = stack.pop() {
            if is_cancelled() || visited_dirs.len() >= MAX_VISITED_DIRS {
                break;
            }
            let Ok(dir_meta) = fs::symlink_metadata(&dir_path) else {
                breakdown.inaccessible_dirs += 1;
                continue;
            };
            if dir_meta.file_type().is_symlink() || dir_meta.dev() != root_dev {
                continue;
            }
            if !visited_dirs.insert((dir_meta.dev(), dir_meta.ino())) {
                continue;
            }
            if policy.is_path_protected(&dir_path, None) {
                continue;
            }
            breakdown.scanned_dirs += 1;

            if let Some((container_kind, pkg, pkg_root, _rel)) = parse_app_container_path(&dir_path) {
                if policy.is_path_protected(&dir_path, Some(&pkg)) {
                    continue;
                }
                if policy.orphaned_data_enabled && !all_installed.is_empty() && !all_installed.contains(&pkg) {
                    if orphan_roots_emitted.insert(pkg_root.clone()) {
                        if let Ok(orphan_meta) = fs::symlink_metadata(&pkg_root) {
                            let (total_sz, total_phys) = compute_subtree_size(&pkg_root, root_dev);
                            let risk = if container_kind == "EXTERNAL_ANDROID_MEDIA" {
                                RiskTier::Review
                            } else {
                                RiskTier::Safe
                            };
                            items.push(PlanItem {
                                id: format!("orphan_{:x}_{:x}", orphan_meta.dev(), orphan_meta.ino()),
                                path: pkg_root,
                                category: CleanupCategory::OrphanedData,
                                package_name: pkg.clone(),
                                reason: format!(
                                    "Uninstalled app leftover ({container_kind}): package '{pkg}' absent across all users and packages.xml"
                                ),
                                risk,
                                dev: orphan_meta.dev(),
                                ino: orphan_meta.ino(),
                                size_bytes: total_sz,
                                physical_bytes: total_phys,
                                mtime_sec: orphan_meta.mtime(),
                                is_dir: true,
                                keeper_path: String::new(),
                            });
                        }
                    }
                    continue;
                }
            }

            let Ok(rd) = fs::read_dir(&dir_path) else {
                breakdown.inaccessible_dirs += 1;
                continue;
            };

            let mut child_count = 0usize;
            for entry_res in rd {
                if is_cancelled() {
                    break;
                }
                let Ok(entry) = entry_res else {
                    continue;
                };
                child_count += 1;
                let child_path = entry.path();
                let Ok(meta) = fs::symlink_metadata(&child_path) else {
                    continue;
                };
                let ft = meta.file_type();
                if ft.is_symlink() {
                    continue;
                }
                if ft.is_dir() {
                    if meta.dev() != root_dev {
                        continue;
                    }
                    stack.push(child_path);
                    continue;
                }
                if !ft.is_file() || ft.is_fifo() || ft.is_socket() || ft.is_char_device() || ft.is_block_device() {
                    continue;
                }

                let size = meta.size();
                let phys = meta.blocks().saturating_mul(512);
                let mtime_sec = meta.mtime();
                let dev = meta.dev();
                let ino = meta.ino();

                breakdown.scanned_files += 1;
                SCANNED_FILES.fetch_add(1, Ordering::Relaxed);
                SCANNED_BYTES.fetch_add(size, Ordering::Relaxed);

                let is_new_inode = counted_inodes.insert((dev, ino));
                let app_container = parse_app_container_path(&child_path);
                let is_app_cache_path = app_container
                    .as_ref()
                    .map(|(_, _, _, rel)| classify_app_cache_subpath(rel).is_some())
                    .unwrap_or(false);
                if is_new_inode {
                    breakdown.total_measured_bytes += size;
                    breakdown.total_physical_bytes += phys;
                    *dir_sizes.entry(dir_path.clone()).or_insert(0) += size;
                    if let Some((_, ref pkg, _, _)) = app_container {
                        *app_sizes.entry(pkg.clone()).or_insert(0) += size;
                    }
                    if is_app_cache_path {
                        if size >= 10 * 1024 * 1024 {
                            breakdown.large_files.push((child_path.clone(), size, mtime_sec));
                        }
                        breakdown.app_cache_bytes += size;
                    } else {
                        classify_storage_bucket(&child_path, size, mtime_sec, &mut breakdown);
                    }
                }

                if policy.is_path_protected(&child_path, None) {
                    continue;
                }

                let mut claimed = false;

                // 1. App Cache
                if let Some((_kind, pkg, _pkg_root, rel)) = parse_app_container_path(&child_path) {
                    if policy.is_path_protected(&child_path, Some(&pkg)) {
                        continue;
                    }
                    let skip_running = !policy.include_running_apps && ctx.running_packages.contains(&pkg);
                    let skip_protected = ctx.protected_packages.contains(&pkg);
                    if policy.app_cache_enabled && !skip_running && !skip_protected {
                        if let Some(reason_desc) = classify_app_cache_subpath(&rel) {
                            if policy.min_cache_age_secs <= 0 || (now_sec - mtime_sec) >= policy.min_cache_age_secs {
                                items.push(PlanItem {
                                    id: format!("cache_{:x}_{:x}", dev, ino),
                                    path: child_path.clone(),
                                    category: CleanupCategory::AppCache,
                                    package_name: pkg,
                                    reason: reason_desc.to_string(),
                                    risk: if reason_desc.contains("code_cache")
                                        || reason_desc.starts_with("GPU shader")
                                    {
                                        RiskTier::Review
                                    } else {
                                        RiskTier::Safe
                                    },
                                    dev,
                                    ino,
                                    size_bytes: size,
                                    physical_bytes: phys,
                                    mtime_sec,
                                    is_dir: false,
                                    keeper_path: String::new(),
                                });
                                claimed = true;
                            }
                        }
                    }
                }

                // 2. Clutter & Temp
                if !claimed && policy.clutter_enabled {
                    if let Some((clutter_reason, risk)) = classify_clutter_file(
                        &child_path,
                        size,
                        mtime_sec,
                        now_sec,
                        policy.clutter_stale_apks,
                    ) {
                        items.push(PlanItem {
                            id: format!("clutter_{:x}_{:x}", dev, ino),
                            path: child_path.clone(),
                            category: CleanupCategory::ClutterAndTemp,
                            package_name: parse_app_container_path(&child_path)
                                .map(|(_, pkg, _, _)| pkg)
                                .unwrap_or_default(),
                            reason: clutter_reason.to_string(),
                            risk,
                            dev,
                            ino,
                            size_bytes: size,
                            physical_bytes: phys,
                            mtime_sec,
                            is_dir: false,
                            keeper_path: String::new(),
                        });
                        claimed = true;
                    }
                }

                // 3. Custom Rules
                if !claimed {
                    for rule in &policy.custom_rules {
                        if rule.matches(&child_path, size, mtime_sec, now_sec) {
                            items.push(PlanItem {
                                id: format!("rule_{}_{:x}_{:x}", rule.id, dev, ino),
                                path: child_path.clone(),
                                category: CleanupCategory::CustomRule,
                                package_name: parse_app_container_path(&child_path)
                                    .map(|(_, pkg, _, _)| pkg)
                                    .unwrap_or_default(),
                                reason: format!("Matched custom rule '{}'", rule.label),
                                risk: RiskTier::Review,
                                dev,
                                ino,
                                size_bytes: size,
                                physical_bytes: phys,
                                mtime_sec,
                                is_dir: false,
                                keeper_path: String::new(),
                            });
                            claimed = true;
                            break;
                        }
                    }
                }

                // 4. Exact Duplicates Stage 1 & 2 (Size bucketing)
                if !claimed
                    && policy.exact_duplicates_enabled
                    && size >= policy.min_dup_size_bytes
                    && (breakdown.scanned_files as usize) <= MAX_INDEXED_FILES
                {
                    let p_str = child_path.to_string_lossy();
                    if !p_str.starts_with("/data/data/") && !p_str.starts_with("/data/user") {
                        dup_candidates.entry(size).or_default().push(FileRecord {
                            path: child_path,
                            dev,
                            ino,
                            size,
                            physical: phys,
                            mtime_sec,
                        });
                    }
                }
            }

            // Empty Folder detection (non-root, outside app containers & Recovery Bin)
            if child_count == 0
                && policy.clutter_enabled
                && policy.clutter_empty_folders
                && !root_set.contains(&dir_path)
                && parse_app_container_path(&dir_path).is_none()
                && !dir_path.to_string_lossy().contains("/.resik_recovery")
                && !is_forbidden_or_unsafe_path(&dir_path)
            {
                items.push(PlanItem {
                    id: format!("empty_dir_{:x}_{:x}", dir_meta.dev(), dir_meta.ino()),
                    path: dir_path,
                    category: CleanupCategory::ClutterAndTemp,
                    package_name: String::new(),
                    reason: "Empty folder with zero files or subdirectories".to_string(),
                    risk: RiskTier::Safe,
                    dev: dir_meta.dev(),
                    ino: dir_meta.ino(),
                    size_bytes: 0,
                    physical_bytes: dir_meta.blocks().saturating_mul(512),
                    mtime_sec: dir_meta.mtime(),
                    is_dir: true,
                    keeper_path: String::new(),
                });
            }
        }
    }

    if policy.exact_duplicates_enabled && !is_cancelled() {
        set_phase("checking_duplicates");
        run_five_stage_duplicates(dup_candidates, &mut items);
    }

    breakdown.large_files.sort_by(|a, b| b.1.cmp(&a.1));
    breakdown.large_files.truncate(25);

    let mut rollups: Vec<(PathBuf, u64)> = dir_sizes.into_iter().collect();
    rollups.sort_by(|a, b| b.1.cmp(&a.1));
    rollups.truncate(25);
    breakdown.dir_rollups = rollups;

    let mut apps: Vec<(String, u64)> = app_sizes.into_iter().collect();
    apps.sort_by(|a, b| b.1.cmp(&a.1));
    apps.truncate(15);
    breakdown.app_rollups = apps;

    rollup_named_cache_dirs(&mut items);
    append_system_cleanup_items(&mut items);

    // Sort items largest-first so the most impactful reclaimable items are always prioritized.
    items.sort_by(|a, b| b.size_bytes.cmp(&a.size_bytes).then_with(|| a.id.cmp(&b.id)));

    let plan_digest = CleanupPlan::compute_digest(&items);
    let plan = CleanupPlan {
        created_epoch: now_sec,
        plan_digest,
        scanned_files: breakdown.scanned_files,
        scanned_bytes: breakdown.total_measured_bytes,
        inaccessible_dirs: breakdown.inaccessible_dirs,
        duration_ms: start.elapsed().as_millis() as u64,
        items,
    };
    (plan, breakdown)
}

fn classify_storage_bucket(path: &Path, size: u64, mtime_sec: i64, breakdown: &mut StorageBreakdown) {
    if size >= 10 * 1024 * 1024 {
        breakdown.large_files.push((path.to_path_buf(), size, mtime_sec));
    }
    let ext = path
        .extension()
        .map(|e| e.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    match ext.as_str() {
        "jpg" | "jpeg" | "png" | "webp" | "heic" | "heif" | "gif" | "mp4" | "mkv" | "webm"
        | "mov" | "mp3" | "flac" | "ogg" | "wav" | "m4a" => {
            breakdown.media_bytes += size;
        }
        "apk" | "xapk" | "apks" | "zip" | "tar" | "gz" | "xz" | "zst" | "7z" | "rar" => {
            breakdown.archive_apk_bytes += size;
        }
        "pdf" | "doc" | "docx" | "xls" | "xlsx" | "ppt" | "pptx" | "txt" | "md" | "csv" => {
            breakdown.document_bytes += size;
        }
        _ => {
            breakdown.other_bytes += size;
        }
    }
}

fn compute_subtree_size(root: &Path, root_dev: u64) -> (u64, u64) {
    let mut total_size = 0u64;
    let mut total_phys = 0u64;
    let mut stack = vec![root.to_path_buf()];
    let mut visited = HashSet::new();
    while let Some(p) = stack.pop() {
        let Ok(m) = fs::symlink_metadata(&p) else {
            continue;
        };
        if m.file_type().is_symlink() || (m.is_dir() && m.dev() != root_dev) {
            continue;
        }
        if !visited.insert((m.dev(), m.ino())) {
            continue;
        }
        if m.is_file() {
            total_size += m.size();
            total_phys += m.blocks().saturating_mul(512);
        } else if m.is_dir() {
            if let Ok(rd) = fs::read_dir(&p) {
                for ent in rd.flatten() {
                    stack.push(ent.path());
                }
            }
        }
    }
    (total_size, total_phys)
}

fn run_five_stage_duplicates(
    size_buckets: BTreeMap<u64, Vec<FileRecord>>,
    items: &mut Vec<PlanItem>,
) {
    for (size, bucket) in size_buckets {
        if is_cancelled() {
            break;
        }
        if bucket.len() < 2 || size == 0 {
            continue;
        }
        let mut unique_inodes = HashSet::new();
        let mut distinct_files = Vec::with_capacity(bucket.len());
        for rec in bucket {
            if unique_inodes.insert((rec.dev, rec.ino)) {
                distinct_files.push(rec);
            }
        }
        if distinct_files.len() < 2 {
            continue;
        }

        // Stage 3: 16 KiB partial fingerprint
        let mut partial_groups: HashMap<[u8; 32], Vec<FileRecord>> = HashMap::new();
        for rec in distinct_files {
            if let Ok(fp) = compute_partial_16k_fingerprint(&rec.path, rec.size) {
                partial_groups.entry(fp).or_default().push(rec);
            }
        }

        // Stage 4: Full streaming SHA-256
        for (_fp, pgroup) in partial_groups {
            if pgroup.len() < 2 {
                continue;
            }
            let mut full_groups: HashMap<[u8; 32], Vec<FileRecord>> = HashMap::new();
            for rec in pgroup {
                if let Ok(digest) = compute_full_sha256(&rec.path) {
                    full_groups.entry(digest).or_default().push(rec);
                }
            }

            // Stage 5: Mandatory 64 KiB byte-for-byte equality verification
            for (digest, mut fgroup) in full_groups {
                if fgroup.len() < 2 {
                    continue;
                }
                fgroup.sort_by_key(keeper_rank);
                let keeper = &fgroup[0];
                let keeper_display = keeper.path.to_string_lossy().into_owned();
                let digest_short = &hex_encode(&digest)[..12];

                for candidate in &fgroup[1..] {
                    if let Ok(true) = verify_files_byte_equal(&keeper.path, &candidate.path) {
                        items.push(PlanItem {
                            id: format!("dup_{:x}_{:x}", candidate.dev, candidate.ino),
                            path: candidate.path.clone(),
                            category: CleanupCategory::ExactDuplicate,
                            package_name: parse_app_container_path(&candidate.path)
                                .map(|(_, pkg, _, _)| pkg)
                                .unwrap_or_default(),
                            reason: format!(
                                "Byte-verified exact duplicate (SHA-256 {digest_short}…); keeping original at {keeper_display}"
                            ),
                            risk: RiskTier::Review,
                            dev: candidate.dev,
                            ino: candidate.ino,
                            size_bytes: candidate.size,
                            physical_bytes: candidate.physical,
                            mtime_sec: candidate.mtime_sec,
                            is_dir: false,
                            keeper_path: keeper_display.clone(),
                        });
                    }
                }
            }
        }
    }
}

// ============================================================================
// 7. TOCTOU-Validated Execution & Quota-Guarded Recovery Bin
// ============================================================================

#[derive(Clone, Debug, Default)]
pub struct ExecutionReport {
    pub dry_run: bool,
    pub used_recovery_bin: bool,
    pub deleted_count: u64,
    pub quarantined_count: u64,
    pub freed_bytes: u64,
    pub skipped_toctou_count: u64,
    pub error_count: u64,
    pub removed_ids: Vec<String>,
    pub details: Vec<String>,
}

fn recovery_bin_usage_bytes(bin_dir: &Path) -> u64 {
    let Ok(rd) = fs::read_dir(bin_dir) else {
        return 0;
    };
    let mut total = 0u64;
    for ent in rd.flatten() {
        if ent.path().extension().and_then(|e| e.to_str()) == Some("meta") {
            continue;
        }
        if let Ok(m) = fs::symlink_metadata(ent.path()) {
            if m.is_file() {
                total = total.saturating_add(m.size());
            }
        }
    }
    total
}

pub fn execute_validated_plan(
    plan: &CleanupPlan,
    selected_ids: Option<&HashSet<String>>,
    dry_run: bool,
    use_recovery_bin: bool,
    recovery_dir: &Path,
    recovery_quota_bytes: u64,
) -> ExecutionReport {
    let mut report = ExecutionReport {
        dry_run,
        used_recovery_bin: use_recovery_bin,
        ..Default::default()
    };

    let expected_digest = CleanupPlan::compute_digest(&plan.items);
    if !plan.plan_digest.is_empty() && plan.plan_digest != expected_digest {
        // A stored digest can disagree with the rows when a path contained a tab
        // or newline that the TSV writer replaced. Aborting here made every clean
        // report "nothing removed" while the files stayed on disk. Each row is
        // still rechecked by dev/ino/size/mtime before it is unlinked.
        report.details.push(
            "Plan digest differed from saved rows; continuing with inode checks".to_string(),
        );
    }

    set_phase(if dry_run { "dry_run" } else { "cleaning" });
    let mut current_bin_bytes = if use_recovery_bin && !dry_run {
        let _ = fs::create_dir_all(recovery_dir);
        recovery_bin_usage_bytes(recovery_dir)
    } else {
        0
    };

    for item in &plan.items {
        if is_cancelled() {
            report.details.push("Operation cancelled by user".to_string());
            break;
        }
        if let Some(sel) = selected_ids {
            if !sel.contains(&item.id) {
                continue;
            }
        }
        if is_forbidden_or_unsafe_path(&item.path) || is_protected_game_data(&item.path) {
            report.skipped_toctou_count += 1;
            report.details.push(format!(
                "Kept game data or forbidden path: {}",
                item.path.display()
            ));
            continue;
        }

        let Ok(live_meta) = fs::symlink_metadata(&item.path) else {
            report.skipped_toctou_count += 1;
            continue;
        };
        if live_meta.file_type().is_symlink()
            || live_meta.dev() != item.dev
            || live_meta.ino() != item.ino
            || (!item.is_dir && (live_meta.size() != item.size_bytes || live_meta.mtime() != item.mtime_sec))
        {
            report.skipped_toctou_count += 1;
            report.details.push(format!(
                "Skipped modified/replaced inode (TOCTOU guard): {}",
                item.path.display()
            ));
            continue;
        }

        if dry_run {
            report.deleted_count += 1;
            report.freed_bytes += item.size_bytes;
            continue;
        }

        // Quota-guarded Recovery Bin move.
        // For REVIEW-tier items, NEVER silently fall back to permanent deletion if quarantine fails or quota is full.
        // Files already inside the download recycle bin are deleted in place. Parking them in
        // the 2 GB Recovery Bin fills the quota and the next file is reported as a bare error.
        let path_text = item.path.to_string_lossy();
        let already_trashed = path_text.contains("/.trash-storage/")
            || path_text.ends_with("/.trash-storage");
        let fits_quota = recovery_quota_bytes == 0
            || current_bin_bytes.saturating_add(item.size_bytes) <= recovery_quota_bytes;
        if use_recovery_bin && !item.is_dir && !already_trashed {
            if fits_quota {
                match move_file_to_recovery_bin(
                    &item.path,
                    &item.id,
                    item.size_bytes,
                    item.category.as_str(),
                    recovery_dir,
                ) {
                    Ok(_) => {
                        current_bin_bytes = current_bin_bytes.saturating_add(item.size_bytes);
                        report.quarantined_count += 1;
                        report.freed_bytes += item.size_bytes;
                        report.removed_ids.push(item.id.clone());
                        continue;
                    }
                    Err(e) if item.risk == RiskTier::Review => {
                        report.error_count += 1;
                        report.details.push(format!(
                            "Preserved REVIEW item (Recovery Bin move failed: {}): {}",
                            e,
                            item.path.display()
                        ));
                        continue;
                    }
                    Err(_) => {}
                }
            } else if item.risk == RiskTier::Review {
                report.error_count += 1;
                report.details.push(format!(
                    "Preserved REVIEW item (Recovery Bin quota reached): {}",
                    item.path.display()
                ));
                continue;
            }
        }

        let res = if item.is_dir {
            remove_dir_tree_descriptor_safe(&item.path, item.dev)
        } else {
            open_parent_descriptor_nofol(&item.path)
                .and_then(|(parent_fd, name)| parent_fd.unlink_child(name, false))
        };

        match res {
            Ok(()) => {
                report.deleted_count += 1;
                report.freed_bytes += item.size_bytes;
                report.removed_ids.push(item.id.clone());
            }
            Err(e) => {
                report.error_count += 1;
                report.details.push(format!("{}: {}", item.path.display(), e));
            }
        }
    }
    report
}

pub fn move_file_to_recovery_bin(
    src: &Path,
    id: &str,
    size: u64,
    category: &str,
    recovery_dir: &Path,
) -> Result<String, String> {
    if is_forbidden_or_unsafe_path(src) {
        return Err("forbidden source path".to_string());
    }
    fs::create_dir_all(recovery_dir).map_err(|e| e.to_string())?;
    let ts = now_unix_sec();
    let entry_id = format!("{}_{}", id, ts);
    let meta_path = recovery_dir.join(format!("{}.meta", entry_id));
    let (src_parent_fd, src_name) = open_parent_descriptor_nofol(src)?;
    let dst_dir_fd = OwnedDirFd::open_root(recovery_dir)?;
    src_parent_fd.rename_child_to(src_name, &dst_dir_fd, OsStr::new(&entry_id))?;
    let (orig_uid, orig_gid) = fs::symlink_metadata(recovery_dir.join(&entry_id))
        .map(|m| (m.uid(), m.gid()))
        .unwrap_or((0, 0));
    let meta = format!(
        "id={}\norig={}\nsize={}\ncat={}\nts={}\nuid={}\ngid={}\n",
        entry_id,
        src.to_string_lossy(),
        size,
        category,
        ts,
        orig_uid,
        orig_gid
    );
    fs::write(&meta_path, meta.as_bytes()).map_err(|e| e.to_string())?;
    Ok(entry_id)
}

pub fn restore_recovery_bin_entries(
    recovery_dir: &Path,
    selected_ids: Option<&HashSet<String>>,
) -> u64 {
    let mut restored = 0u64;
    let Ok(rd) = fs::read_dir(recovery_dir) else {
        return 0;
    };
    for ent in rd.flatten() {
        let meta_path = ent.path();
        if meta_path.extension().and_then(|e| e.to_str()) != Some("meta") {
            continue;
        }
        let Ok(meta_txt) = fs::read_to_string(&meta_path) else {
            continue;
        };
        let id = meta_txt
            .lines()
            .find_map(|l| l.strip_prefix("id="))
            .unwrap_or_default();
        if let Some(sel) = selected_ids {
            if !sel.is_empty() && !sel.contains(id) {
                continue;
            }
        }
        let payload_path = meta_path.with_extension("");
        if let Some(orig) = meta_txt
            .lines()
            .find_map(|l| l.strip_prefix("orig=").map(PathBuf::from))
        {
            if !is_forbidden_or_unsafe_path(&orig) && !orig.exists() {
                let orig_uid: Option<u32> = meta_txt
                    .lines()
                    .find_map(|l| l.strip_prefix("uid="))
                    .and_then(|s| s.parse().ok());
                let orig_gid: Option<u32> = meta_txt
                    .lines()
                    .find_map(|l| l.strip_prefix("gid="))
                    .and_then(|s| s.parse().ok());
                if let Some(parent) = orig.parent() {
                    let existed = parent.exists();
                    if fs::create_dir_all(parent).is_ok() && !existed {
                        if let (Some(u), Some(g)) = (orig_uid, orig_gid) {
                            if u > 0 || g > 0 {
                                if let Ok(c_par) = CString::new(parent.as_os_str().as_bytes()) {
                                    unsafe {
                                        let _ = chown(c_par.as_ptr(), u, g);
                                    }
                                }
                            }
                        }
                    }
                }
                if fs::rename(&payload_path, &orig).is_ok() {
                    let _ = fs::remove_file(&meta_path);
                    restored += 1;
                }
            }
        }
    }
    restored
}

pub fn purge_recovery_bin_entries(
    recovery_dir: &Path,
    selected_ids: Option<&HashSet<String>>,
    expired_only: bool,
    retention_days: u32,
    now_sec: i64,
) -> u64 {
    let mut purged = 0u64;
    let ttl_secs = (retention_days.max(1) as i64) * 86_400;
    let Ok(rd) = fs::read_dir(recovery_dir) else {
        return 0;
    };
    for ent in rd.flatten() {
        let meta_path = ent.path();
        if meta_path.extension().and_then(|e| e.to_str()) != Some("meta") {
            continue;
        }
        let Ok(meta_txt) = fs::read_to_string(&meta_path) else {
            continue;
        };
        let id = meta_txt
            .lines()
            .find_map(|l| l.strip_prefix("id="))
            .unwrap_or_default();
        let ts: i64 = meta_txt
            .lines()
            .find_map(|l| l.strip_prefix("ts="))
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);

        if let Some(sel) = selected_ids {
            if !sel.is_empty() && !sel.contains(id) {
                continue;
            }
        }
        if expired_only && (now_sec - ts) < ttl_secs {
            continue;
        }
        let payload_path = meta_path.with_extension("");
        let _ = fs::remove_file(&payload_path);
        if fs::remove_file(&meta_path).is_ok() {
            purged += 1;
        }
    }
    purged
}

fn remove_dir_tree_descriptor_safe(root: &Path, root_dev: u64) -> Result<(), String> {
    if is_forbidden_or_unsafe_path(root) {
        return Err("forbidden directory tree".to_string());
    }
    let meta = fs::symlink_metadata(root).map_err(|e| e.to_string())?;
    if meta.file_type().is_symlink() || meta.dev() != root_dev {
        return Err("symlink or mount boundary mismatch".to_string());
    }
    // Snapshot names first. Unlinking during readdir skips later entries on ext4,
    // then rmdir fails with "directory not empty" and the whole folder is one error.
    let mut children = Vec::new();
    if let Ok(rd) = fs::read_dir(root) {
        for entry in rd.flatten() {
            children.push(entry.path());
        }
    }
    for child in children {
            let Ok(cmeta) = fs::symlink_metadata(&child) else {
                continue;
            };
            if cmeta.file_type().is_dir() && cmeta.dev() != root_dev {
                return Err("mount boundary crossed inside directory".to_string());
            }
            if cmeta.file_type().is_dir() && !cmeta.file_type().is_symlink() {
                remove_dir_tree_descriptor_safe(&child, root_dev)?;
            } else {
                let (parent_fd, name) = open_parent_descriptor_nofol(&child)?;
                parent_fd.unlink_child(name, false)?;
            }
    }
    let (parent_fd, name) = open_parent_descriptor_nofol(root)?;
    parent_fd.unlink_child(name, true)
}

// ============================================================================
// 8. JSON Serialization & Atomic Policy Persistence (Including Activity Log)
// ============================================================================

fn json_escape(s: &str) -> String {
    let bytes = s.as_bytes();
    let Some(first) = simd_find_json_escape_needed(bytes) else {
        return s.to_string();
    };
    let mut out = String::with_capacity(s.len() + 8);
    out.push_str(&s[..first]);
    let mut i = first;
    while i < bytes.len() {
        let rest = &bytes[i..];
        let Some(rel) = simd_find_json_escape_needed(rest) else {
            out.push_str(&s[i..]);
            break;
        };
        if rel > 0 {
            out.push_str(&s[i..i + rel]);
            i += rel;
        }
        match bytes[i] {
            b'"' => out.push_str("\\\""),
            b'\\' => out.push_str("\\\\"),
            b'\n' => out.push_str("\\n"),
            b'\r' => out.push_str("\\r"),
            b'\t' => out.push_str("\\t"),
            b => out.push_str(&format!("\\u{:04x}", b as u32)),
        }
        i += 1;
    }
    out
}

pub fn load_policy_from_disk(dir: &Path) -> ResikPolicy {
    let path = dir.join("policy.json");
    let Ok(raw) = fs::read_to_string(&path) else {
        return ResikPolicy::default();
    };
    parse_policy_kv(&raw)
}

pub fn save_policy_to_disk(dir: &Path, policy: &ResikPolicy) -> Result<(), String> {
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let tmp_path = dir.join("policy.json.tmp");
    let final_path = dir.join("policy.json");
    let json = serialize_policy_json(policy);
    {
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&tmp_path)
            .map_err(|e| e.to_string())?;
        f.write_all(json.as_bytes()).map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
    }
    fs::rename(&tmp_path, &final_path).map_err(|e| e.to_string())
}

pub fn serialize_policy_json(p: &ResikPolicy) -> String {
    let ex_pkgs = p
        .protected_packages
        .iter()
        .map(|s| format!("\"{}\"", json_escape(s)))
        .collect::<Vec<_>>()
        .join(",");
    let ex_paths = p
        .protected_paths
        .iter()
        .map(|s| format!("\"{}\"", json_escape(s)))
        .collect::<Vec<_>>()
        .join(",");
    let ex_segs = p
        .protected_segments
        .iter()
        .map(|s| format!("\"{}\"", json_escape(s)))
        .collect::<Vec<_>>()
        .join(",");
    let rules_json = p
        .custom_rules
        .iter()
        .map(|r| {
            format!(
                "{{\"id\":\"{}\",\"label\":\"{}\",\"enabled\":{},\"root_scope\":\"{}\",\
                 \"required_segment\":\"{}\",\"extension\":\"{}\",\"min_age_secs\":{},\"min_size_bytes\":{}}}",
                json_escape(&r.id),
                json_escape(&r.label),
                r.enabled,
                json_escape(&r.root_scope),
                json_escape(&r.required_segment),
                json_escape(&r.extension),
                r.min_age_secs,
                r.min_size_bytes
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    let activity_json = p
        .activity_log
        .iter()
        .map(|h| {
            format!(
                "{{\"ts_epoch\":{},\"freed_bytes\":{},\"deleted_count\":{},\"quarantined_count\":{},\"dry_run\":{}}}",
                h.ts_epoch, h.freed_bytes, h.deleted_count, h.quarantined_count, h.dry_run
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    format!(
        "{{\"app_cache_enabled\":{},\"orphaned_data_enabled\":{},\"clutter_enabled\":{},\
         \"clutter_empty_folders\":{},\"clutter_stale_apks\":{},\"exact_duplicates_enabled\":{},\
         \"include_running_apps\":{},\"min_cache_age_secs\":{},\"min_dup_size_bytes\":{},\
         \"recovery_bin_enabled\":{},\"recovery_retention_days\":{},\"recovery_quota_bytes\":{},\
         \"auto_clean_enabled\":{},\"auto_clean_interval_hours\":{},\
         \"protected_packages\":[{}],\"protected_paths\":[{}],\"protected_segments\":[{}],\
         \"custom_rules\":[{}],\"activity_log\":[{}],\
         \"total_freed_bytes\":{},\"last_scan_epoch\":{},\"last_clean_epoch\":{}}}",
        p.app_cache_enabled,
        p.orphaned_data_enabled,
        p.clutter_enabled,
        p.clutter_empty_folders,
        p.clutter_stale_apks,
        p.exact_duplicates_enabled,
        p.include_running_apps,
        p.min_cache_age_secs,
        p.min_dup_size_bytes,
        p.recovery_bin_enabled,
        p.recovery_retention_days,
        p.recovery_quota_bytes,
        p.auto_clean_enabled,
        p.auto_clean_interval_hours,
        ex_pkgs,
        ex_paths,
        ex_segs,
        rules_json,
        activity_json,
        p.total_freed_bytes,
        p.last_scan_epoch,
        p.last_clean_epoch
    )
}

fn parse_json_string_at(bytes: &[u8], start_quote: usize) -> Option<(String, usize)> {
    if bytes.get(start_quote) != Some(&b'"') {
        return None;
    }
    let mut i = start_quote + 1;
    let mut out = String::new();
    while i < bytes.len() {
        let rel = simd_find_json_quote_or_backslash(&bytes[i..])?;
        if rel > 0 {
            let chunk = std::str::from_utf8(&bytes[i..i + rel]).ok()?;
            out.push_str(chunk);
            i += rel;
        }
        match bytes[i] {
            b'"' => return Some((out, i + 1)),
            b'\\' => {
                i += 1;
                if i >= bytes.len() {
                    return None;
                }
                match bytes[i] {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000c}'),
                    b'u' if i + 4 < bytes.len() => {
                        if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 5]) {
                            if let Ok(code) = u32::from_str_radix(hex, 16) {
                                if let Some(ch) = char::from_u32(code) {
                                    out.push(ch);
                                }
                            }
                        }
                        i += 4;
                    }
                    other => out.push(other as char),
                }
                i += 1;
            }
            _ => unreachable!(),
        }
    }
    None
}

fn find_json_value_start(raw: &str, key: &str) -> Option<usize> {
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'"' {
            if let Some((parsed_key, next_i)) = parse_json_string_at(bytes, i) {
                let mut j = next_i;
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j < bytes.len() && bytes[j] == b':' {
                    j += 1;
                    while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                        j += 1;
                    }
                    if parsed_key == key {
                        return Some(j);
                    }
                }
                i = next_i;
                continue;
            }
        }
        i += 1;
    }
    None
}

fn find_matching_bracket(bytes: &[u8], open_idx: usize, open_ch: u8, close_ch: u8) -> Option<usize> {
    if bytes.get(open_idx) != Some(&open_ch) {
        return None;
    }
    let mut depth = 0usize;
    let mut i = open_idx;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => {
                if let Some((_, next_i)) = parse_json_string_at(bytes, i) {
                    i = next_i;
                    continue;
                }
                return None;
            }
            c if c == open_ch => depth += 1,
            c if c == close_ch => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn extract_json_bool(raw: &str, key: &str, default: bool) -> bool {
    if let Some(val_idx) = find_json_value_start(raw, key) {
        let rest = &raw[val_idx..];
        if rest.starts_with("true") {
            return true;
        }
        if rest.starts_with("false") {
            return false;
        }
    }
    default
}

fn extract_json_u64(raw: &str, key: &str, default: u64) -> u64 {
    if let Some(val_idx) = find_json_value_start(raw, key) {
        let rest = &raw[val_idx..];
        let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
        if let Ok(v) = digits.parse::<u64>() {
            return v;
        }
    }
    default
}

fn extract_json_string(raw: &str, key: &str) -> String {
    if let Some(val_idx) = find_json_value_start(raw, key) {
        if let Some((s, _)) = parse_json_string_at(raw.as_bytes(), val_idx) {
            return s;
        }
    }
    String::new()
}

fn extract_json_string_array(raw: &str, key: &str) -> Option<Vec<String>> {
    let val_idx = find_json_value_start(raw, key)?;
    let bytes = raw.as_bytes();
    let close_idx = find_matching_bracket(bytes, val_idx, b'[', b']')?;
    let mut out = Vec::new();
    let mut i = val_idx + 1;
    while i < close_idx {
        if bytes[i] == b'"' {
            if let Some((s, next_i)) = parse_json_string_at(bytes, i) {
                if !s.is_empty() {
                    out.push(s);
                }
                i = next_i;
                continue;
            }
        }
        i += 1;
    }
    Some(out)
}

fn extract_json_object_array<'a>(raw: &'a str, key: &str) -> Vec<&'a str> {
    let Some(val_idx) = find_json_value_start(raw, key) else {
        return Vec::new();
    };
    let bytes = raw.as_bytes();
    let Some(close_idx) = find_matching_bracket(bytes, val_idx, b'[', b']') else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut i = val_idx + 1;
    while i < close_idx {
        if bytes[i] == b'{' {
            if let Some(obj_end) = find_matching_bracket(bytes, i, b'{', b'}') {
                out.push(&raw[i..=obj_end]);
                i = obj_end + 1;
                continue;
            }
        }
        i += 1;
    }
    out
}

fn extract_custom_rules(raw: &str) -> Vec<CustomRule> {
    let mut rules = Vec::new();
    for obj in extract_json_object_array(raw, "custom_rules") {
        let id = extract_json_string(obj, "id");
        if id.is_empty() {
            continue;
        }
        rules.push(CustomRule {
            id,
            label: extract_json_string(obj, "label"),
            enabled: extract_json_bool(obj, "enabled", true),
            root_scope: extract_json_string(obj, "root_scope"),
            required_segment: extract_json_string(obj, "required_segment"),
            extension: extract_json_string(obj, "extension"),
            min_age_secs: extract_json_u64(obj, "min_age_secs", 0) as i64,
            min_size_bytes: extract_json_u64(obj, "min_size_bytes", 0),
        });
    }
    rules
}

fn extract_activity_log(raw: &str) -> Vec<ActivityEntry> {
    let mut entries = Vec::new();
    for obj in extract_json_object_array(raw, "activity_log") {
        let ts = extract_json_u64(obj, "ts_epoch", 0) as i64;
        if ts == 0 {
            continue;
        }
        entries.push(ActivityEntry {
            ts_epoch: ts,
            freed_bytes: extract_json_u64(obj, "freed_bytes", 0),
            deleted_count: extract_json_u64(obj, "deleted_count", 0),
            quarantined_count: extract_json_u64(obj, "quarantined_count", 0),
            dry_run: extract_json_bool(obj, "dry_run", false),
        });
    }
    entries.truncate(MAX_ACTIVITY_LOG_ENTRIES);
    entries
}

pub fn parse_policy_kv(raw: &str) -> ResikPolicy {
    let def = ResikPolicy::default();
    ResikPolicy {
        app_cache_enabled: extract_json_bool(raw, "app_cache_enabled", def.app_cache_enabled),
        orphaned_data_enabled: extract_json_bool(raw, "orphaned_data_enabled", def.orphaned_data_enabled),
        clutter_enabled: extract_json_bool(raw, "clutter_enabled", def.clutter_enabled),
        clutter_empty_folders: extract_json_bool(raw, "clutter_empty_folders", def.clutter_empty_folders),
        clutter_stale_apks: extract_json_bool(raw, "clutter_stale_apks", def.clutter_stale_apks),
        exact_duplicates_enabled: extract_json_bool(raw, "exact_duplicates_enabled", def.exact_duplicates_enabled),
        include_running_apps: extract_json_bool(raw, "include_running_apps", def.include_running_apps),
        min_cache_age_secs: extract_json_u64(raw, "min_cache_age_secs", def.min_cache_age_secs as u64) as i64,
        min_dup_size_bytes: extract_json_u64(raw, "min_dup_size_bytes", def.min_dup_size_bytes),
        recovery_bin_enabled: extract_json_bool(raw, "recovery_bin_enabled", def.recovery_bin_enabled),
        recovery_retention_days: extract_json_u64(raw, "recovery_retention_days", def.recovery_retention_days as u64) as u32,
        recovery_quota_bytes: extract_json_u64(raw, "recovery_quota_bytes", def.recovery_quota_bytes),
        auto_clean_enabled: extract_json_bool(raw, "auto_clean_enabled", def.auto_clean_enabled),
        auto_clean_interval_hours: extract_json_u64(raw, "auto_clean_interval_hours", def.auto_clean_interval_hours as u64) as u32,
        protected_packages: extract_json_string_array(raw, "protected_packages").unwrap_or(def.protected_packages),
        protected_paths: extract_json_string_array(raw, "protected_paths").unwrap_or(def.protected_paths),
        protected_segments: extract_json_string_array(raw, "protected_segments").unwrap_or(def.protected_segments),
        custom_rules: extract_custom_rules(raw),
        activity_log: extract_activity_log(raw),
        total_freed_bytes: extract_json_u64(raw, "total_freed_bytes", def.total_freed_bytes),
        last_scan_epoch: extract_json_u64(raw, "last_scan_epoch", def.last_scan_epoch as u64) as i64,
        last_clean_epoch: extract_json_u64(raw, "last_clean_epoch", def.last_clean_epoch as u64) as i64,
    }
}

/// Persists the active `CleanupPlan` atomically to `<state_dir>/last_plan.tsv` so that
/// if `resikd` exits to 0 KB idle RAM while the user reviews results for >30s, a freshly
/// woken `resikd` reloads and TOCTOU-verifies the exact same plan seamlessly.
pub fn save_plan_to_disk(dir: &Path, plan: &CleanupPlan) -> Result<(), String> {
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let tmp_path = dir.join("last_plan.tsv.tmp");
    let final_path = dir.join("last_plan.tsv");
    let mut buf = String::with_capacity(plan.items.len() * 128 + 128);
    buf.push_str(&format!(
        "H\t{}\t{}\t{}\t{}\t{}\t{}\n",
        plan.created_epoch,
        plan.plan_digest,
        plan.scanned_files,
        plan.scanned_bytes,
        plan.inaccessible_dirs,
        plan.duration_ms
    ));
    for it in &plan.items {
        let safe_path = it.path.to_string_lossy().replace(['\t', '\n', '\r'], " ");
        let safe_reason = it.reason.replace(['\t', '\n', '\r'], " ");
        let safe_keeper = it.keeper_path.replace(['\t', '\n', '\r'], " ");
        buf.push_str(&format!(
            "I\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
            it.id,
            safe_path,
            it.category.as_str(),
            it.package_name,
            safe_reason,
            it.risk.as_str(),
            it.dev,
            it.ino,
            it.size_bytes,
            it.physical_bytes,
            it.mtime_sec,
            if it.is_dir { 1 } else { 0 },
            safe_keeper
        ));
    }
    {
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&tmp_path)
            .map_err(|e| e.to_string())?;
        f.write_all(buf.as_bytes()).map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
    }
    fs::rename(&tmp_path, &final_path).map_err(|e| e.to_string())
}

pub fn load_plan_from_disk(dir: &Path) -> Option<CleanupPlan> {
    let raw = fs::read_to_string(dir.join("last_plan.tsv")).ok()?;
    let mut lines = raw.lines();
    let header: Vec<&str> = lines.next()?.split('\t').collect();
    if header.len() < 7 || header[0] != "H" {
        return None;
    }
    let mut items = Vec::new();
    for line in lines {
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() < 14 || cols[0] != "I" {
            continue;
        }
        items.push(PlanItem {
            id: cols[1].to_string(),
            path: PathBuf::from(cols[2]),
            category: CleanupCategory::from_code(cols[3]),
            package_name: cols[4].to_string(),
            reason: cols[5].to_string(),
            risk: RiskTier::from_code(cols[6]),
            dev: cols[7].parse().ok()?,
            ino: cols[8].parse().ok()?,
            size_bytes: cols[9].parse().ok()?,
            physical_bytes: cols[10].parse().ok()?,
            mtime_sec: cols[11].parse().ok()?,
            is_dir: cols[12] == "1",
            keeper_path: cols[13].to_string(),
        });
    }
    // Trust the rows. The header digest is kept only when it still matches;
    // older plans hashed paths before TSV sanitizing and would otherwise
    // reload as "no plan", so Clean deleted nothing.
    let recomputed = CleanupPlan::compute_digest(&items);
    Some(CleanupPlan {
        created_epoch: header[1].parse().ok()?,
        plan_digest: recomputed,
        scanned_files: header[3].parse().ok()?,
        scanned_bytes: header[4].parse().ok()?,
        inaccessible_dirs: header[5].parse().ok()?,
        duration_ms: header[6].parse().ok()?,
        items,
    })
}

pub fn serialize_plan_json(plan: &CleanupPlan, breakdown: &StorageBreakdown) -> String {
    let large_json = breakdown
        .large_files
        .iter()
        .map(|(p, sz, mt)| {
            format!(
                "{{\"path\":\"{}\",\"size_bytes\":{},\"mtime_sec\":{}}}",
                json_escape(&p.to_string_lossy()),
                sz,
                mt
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    let dirs_json = breakdown
        .dir_rollups
        .iter()
        .map(|(p, sz)| {
            format!(
                "{{\"path\":\"{}\",\"size_bytes\":{}}}",
                json_escape(&p.to_string_lossy()),
                sz
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    let apps_json = breakdown
        .app_rollups
        .iter()
        .map(|(pkg, sz)| {
            format!(
                "{{\"package\":\"{}\",\"size_bytes\":{}}}",
                json_escape(pkg),
                sz
            )
        })
        .collect::<Vec<_>>()
        .join(",");

    let fixed_overhead = large_json.len() + dirs_json.len() + apps_json.len() + 1024;
    let items_budget = MAX_BINDER_JSON_BYTES.saturating_sub(fixed_overhead);

    let mut items_json = String::new();
    let mut omitted_items = 0usize;
    for it in &plan.items {
        let entry = format!(
            "{{\"id\":\"{}\",\"path\":\"{}\",\"category\":\"{}\",\"package\":\"{}\",             \"reason\":\"{}\",\"risk\":\"{}\",\"dev\":{},\"ino\":{},\"size_bytes\":{},              \"physical_bytes\":{},\"mtime_sec\":{},\"is_dir\":{},\"keeper_path\":\"{}\"}}",
            json_escape(&it.id),
            json_escape(&it.path.to_string_lossy()),
            it.category.as_str(),
            json_escape(&it.package_name),
            json_escape(&it.reason),
            it.risk.as_str(),
            it.dev,
            it.ino,
            it.size_bytes,
            it.physical_bytes,
            it.mtime_sec,
            it.is_dir,
            json_escape(&it.keeper_path)
        );
        let sep_len = usize::from(!items_json.is_empty());
        if items_json.len() + sep_len + entry.len() > items_budget {
            omitted_items += 1;
            continue;
        }
        if !items_json.is_empty() {
            items_json.push(',');
        }
        items_json.push_str(&entry);
    }

    let reclaimable: u64 = plan.items.iter().map(|i| i.size_bytes).sum();
    format!(
        "{{\"created_epoch\":{},\"plan_digest\":\"{}\",\"scanned_files\":{},         \"scanned_bytes\":{},\"inaccessible_dirs\":{},\"duration_ms\":{},         \"reclaimable_bytes\":{},\"omitted_items\":{},\"breakdown\":{{\"total_measured_bytes\":{},         \"total_physical_bytes\":{},\"app_cache_bytes\":{},\"media_bytes\":{},         \"archive_apk_bytes\":{},\"document_bytes\":{},\"other_bytes\":{},         \"large_files\":[{}],\"dir_rollups\":[{}],\"app_rollups\":[{}]}},\"items\":[{}]}}",
        plan.created_epoch,
        plan.plan_digest,
        plan.scanned_files,
        plan.scanned_bytes,
        plan.inaccessible_dirs,
        plan.duration_ms,
        reclaimable,
        omitted_items,
        breakdown.total_measured_bytes,
        breakdown.total_physical_bytes,
        breakdown.app_cache_bytes,
        breakdown.media_bytes,
        breakdown.archive_apk_bytes,
        breakdown.document_bytes,
        breakdown.other_bytes,
        large_json,
        dirs_json,
        apps_json,
        items_json
    )
}

// ============================================================================
// 9. Panic-Safe C ABI FFI Exports & Multi-Call CLI Entry Point (`resik`)
// ============================================================================

static LAST_PLAN: Mutex<Option<CleanupPlan>> = Mutex::new(None);

fn into_c_string(s: String) -> *mut c_char {
    CString::new(s)
        .unwrap_or_else(|_| CString::new("{}").unwrap())
        .into_raw()
}

unsafe fn c_str_to_string(ptr: *const c_char) -> String {
    if ptr.is_null() {
        return String::new();
    }
    CStr::from_ptr(ptr).to_string_lossy().into_owned()
}

#[no_mangle]
pub extern "C" fn resik_free_string(ptr: *mut c_char) {
    if !ptr.is_null() {
        unsafe {
            let _ = CString::from_raw(ptr);
        }
    }
}

#[no_mangle]
pub extern "C" fn resik_is_busy() -> bool {
    BUSY_FLAG.load(Ordering::Acquire)
}

#[no_mangle]
pub extern "C" fn resik_cancel_operation() {
    request_cancel();
}

#[no_mangle]
pub extern "C" fn resik_status_json() -> *mut c_char {
    let res = panic::catch_unwind(AssertUnwindSafe(|| {
        let phase = ACTIVE_PHASE.lock().map(|g| *g).unwrap_or("idle");
        let busy = BUSY_FLAG.load(Ordering::Relaxed);
        let files = SCANNED_FILES.load(Ordering::Relaxed);
        let bytes = SCANNED_BYTES.load(Ordering::Relaxed);
        format!(
            "{{\"busy\":{},\"phase\":\"{}\",\"scanned_files\":{},\"scanned_bytes\":{}}}",
            busy, phase, files, bytes
        )
    }));
    into_c_string(res.unwrap_or_else(|_| "{\"error\":\"panic\"}".to_string()))
}

#[no_mangle]
pub extern "C" fn resik_get_policy_json() -> *mut c_char {
    let res = panic::catch_unwind(AssertUnwindSafe(|| {
        let pol = load_policy_from_disk(&state_dir());
        serialize_policy_json(&pol)
    }));
    into_c_string(res.unwrap_or_else(|_| "{}".to_string()))
}

#[no_mangle]
pub extern "C" fn resik_set_policy_json(policy_json: *const c_char) -> *mut c_char {
    let res = panic::catch_unwind(AssertUnwindSafe(|| {
        let raw = unsafe { c_str_to_string(policy_json) };
        let existing = load_policy_from_disk(&state_dir());
        let mut pol = parse_policy_kv(&raw);
        if pol.activity_log.is_empty() && !existing.activity_log.is_empty() {
            pol.activity_log = existing.activity_log;
        }
        let _ = save_policy_to_disk(&state_dir(), &pol);
        serialize_policy_json(&pol)
    }));
    into_c_string(res.unwrap_or_else(|_| "{}".to_string()))
}

#[no_mangle]
pub extern "C" fn resik_scan_and_plan_json(
    pkg_ctx_json: *const c_char,
    _options_json: *const c_char,
) -> *mut c_char {
    let res = panic::catch_unwind(AssertUnwindSafe(|| {
        let Some(_busy) = BusyGuard::acquire("scanning") else {
            return "{\"error\":\"busy\"}".to_string();
        };
        let raw_ctx = unsafe { c_str_to_string(pkg_ctx_json) };
        let mut ctx = PackageContext::default();
        if let Some(pkgs) = extract_json_string_array(&raw_ctx, "installed") {
            ctx.installed_packages = pkgs.into_iter().collect();
        }
        if let Some(running) = extract_json_string_array(&raw_ctx, "running") {
            ctx.running_packages = running.into_iter().collect();
        }
        if let Some(prot) = extract_json_string_array(&raw_ctx, "protected") {
            ctx.protected_packages = prot.into_iter().collect();
        }
        if let Some(roots) = extract_json_string_array(&raw_ctx, "roots") {
            ctx.scan_roots = roots.into_iter().map(PathBuf::from).collect();
        }
        let mut pol = load_policy_from_disk(&state_dir());
        let (plan, breakdown) = run_unified_scan_and_plan(&pol, &ctx);
        pol.last_scan_epoch = plan.created_epoch;
        let _ = save_policy_to_disk(&state_dir(), &pol);
        let out = serialize_plan_json(&plan, &breakdown);
        let _ = save_plan_to_disk(&state_dir(), &plan);
        let _ = fs::write(state_dir().join("last_plan.json"), &out);
        if let Ok(mut guard) = LAST_PLAN.lock() {
            *guard = Some(plan);
        }
        out
    }));
    into_c_string(res.unwrap_or_else(|_| "{\"error\":\"scan_panic\"}".to_string()))
}

#[no_mangle]
pub extern "C" fn resik_get_last_plan_json() -> *mut c_char {
    let res = panic::catch_unwind(AssertUnwindSafe(|| {
        let json_path = state_dir().join("last_plan.json");
        if let Ok(raw) = fs::read_to_string(&json_path) {
            if raw.starts_with('{') {
                return raw;
            }
        }
        let plan = LAST_PLAN
            .lock()
            .ok()
            .and_then(|g| g.clone())
            .or_else(|| load_plan_from_disk(&state_dir()));
        match plan {
            Some(plan) => serialize_plan_json(&plan, &StorageBreakdown::default()),
            None => "{}".to_string(),
        }
    }));
    into_c_string(res.unwrap_or_else(|_| "{}".to_string()))
}

#[no_mangle]
pub extern "C" fn resik_execute_plan_json(req_json: *const c_char) -> *mut c_char {
    let res = panic::catch_unwind(AssertUnwindSafe(|| {
        let Some(_busy) = BusyGuard::acquire("cleaning") else {
            return "{\"error\":\"busy\"}".to_string();
        };
        let raw = unsafe { c_str_to_string(req_json) };
        let dry_run = extract_json_bool(&raw, "dry_run", false);
        let use_recovery = extract_json_bool(&raw, "use_recovery_bin", true);
        let selected = extract_json_string_array(&raw, "selected_ids")
            .map(|v| v.into_iter().collect::<HashSet<String>>());

        let plan_opt = LAST_PLAN
            .lock()
            .ok()
            .and_then(|g| g.clone())
            .or_else(|| load_plan_from_disk(&state_dir()));
        let Some(plan) = plan_opt else {
            return "{\"error\":\"no_active_plan\"}".to_string();
        };
        let mut pol = load_policy_from_disk(&state_dir());
        let recovery_dir = state_dir().join("recovery_bin");
        let rep = execute_validated_plan(
            &plan,
            selected.as_ref(),
            dry_run,
            use_recovery,
            &recovery_dir,
            pol.recovery_quota_bytes,
        );
        if !dry_run && (rep.freed_bytes > 0 || rep.deleted_count > 0 || rep.quarantined_count > 0) {
            pol.total_freed_bytes = pol.total_freed_bytes.saturating_add(rep.freed_bytes);
            pol.last_clean_epoch = now_unix_sec();
            pol.activity_log.insert(
                0,
                ActivityEntry {
                    ts_epoch: pol.last_clean_epoch,
                    freed_bytes: rep.freed_bytes,
                    deleted_count: rep.deleted_count,
                    quarantined_count: rep.quarantined_count,
                    dry_run: false,
                },
            );
            pol.activity_log.truncate(MAX_ACTIVITY_LOG_ENTRIES);
            let _ = save_policy_to_disk(&state_dir(), &pol);
            let removed: HashSet<String> = rep.removed_ids.iter().cloned().collect();
            let updated = LAST_PLAN
                .lock()
                .ok()
                .and_then(|g| g.clone())
                .or_else(|| load_plan_from_disk(&state_dir()))
                .map(|mut stored| {
                    stored.items.retain(|item| !removed.contains(&item.id));
                    stored.plan_digest = CleanupPlan::compute_digest(&stored.items);
                    stored
                });
            match updated {
                Some(stored) if stored.items.is_empty() => {
                    let _ = fs::remove_file(state_dir().join("last_plan.tsv"));
                    let _ = fs::remove_file(state_dir().join("last_plan.json"));
                    if let Ok(mut guard) = LAST_PLAN.lock() {
                        *guard = None;
                    }
                }
                Some(stored) => {
                    let _ = save_plan_to_disk(&state_dir(), &stored);
                    let json = serialize_plan_json(&stored, &StorageBreakdown::default());
                    let _ = fs::write(state_dir().join("last_plan.json"), json);
                    if let Ok(mut guard) = LAST_PLAN.lock() {
                        *guard = Some(stored);
                    }
                }
                None => {
                    let _ = fs::remove_file(state_dir().join("last_plan.tsv"));
                    let _ = fs::remove_file(state_dir().join("last_plan.json"));
                }
            }
        }
        let removed_json = rep
            .removed_ids
            .iter()
            .map(|id| format!("\"{}\"", json_escape(id)))
            .collect::<Vec<_>>()
            .join(",");
        let details_json = rep
            .details
            .iter()
            .take(3)
            .map(|line| format!("\"{}\"", json_escape(line)))
            .collect::<Vec<_>>()
            .join(",");
        format!(
            "{{\"dry_run\":{},\"used_recovery_bin\":{},\"deleted_count\":{},\"quarantined_count\":{},\
             \"freed_bytes\":{},\"skipped_toctou_count\":{},\"error_count\":{},\"removed_ids\":[{}],\
             \"details\":[{}]}}",
            rep.dry_run,
            rep.used_recovery_bin,
            rep.deleted_count,
            rep.quarantined_count,
            rep.freed_bytes,
            rep.skipped_toctou_count,
            rep.error_count,
            removed_json,
            details_json
        )
    }));
    into_c_string(res.unwrap_or_else(|_| "{\"error\":\"exec_panic\"}".to_string()))
}

#[no_mangle]
pub extern "C" fn resik_quarantine_path_json(path_c: *const c_char) -> *mut c_char {
    let res = panic::catch_unwind(AssertUnwindSafe(|| {
        let path_str = unsafe { c_str_to_string(path_c) };
        let path = PathBuf::from(&path_str);
        let Ok(meta) = fs::symlink_metadata(&path) else {
            return "{\"ok\":false,\"error\":\"not_found\"}".to_string();
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            return "{\"ok\":false,\"error\":\"not_regular_file\"}".to_string();
        }
        let id = format!("review_{:x}_{:x}", meta.dev(), meta.ino());
        let recovery_dir = state_dir().join("recovery_bin");
        match move_file_to_recovery_bin(&path, &id, meta.size(), "QUICK_REVIEW", &recovery_dir) {
            Ok(eid) => format!(
                "{{\"ok\":true,\"id\":\"{}\",\"size_bytes\":{}}}",
                json_escape(&eid),
                meta.size()
            ),
            Err(e) => format!("{{\"ok\":false,\"error\":\"{}\"}}", json_escape(&e)),
        }
    }));
    into_c_string(res.unwrap_or_else(|_| "{\"ok\":false,\"error\":\"panic\"}".to_string()))
}

#[no_mangle]
pub extern "C" fn resik_list_recovery_bin_json() -> *mut c_char {
    let res = panic::catch_unwind(AssertUnwindSafe(|| {
        let recovery_dir = state_dir().join("recovery_bin");
        let mut entries = Vec::new();
        if let Ok(rd) = fs::read_dir(&recovery_dir) {
            for ent in rd.flatten() {
                let path = ent.path();
                if path.extension().and_then(|e| e.to_str()) == Some("meta") {
                    if let Ok(meta_txt) = fs::read_to_string(&path) {
                        let mut id = String::new();
                        let mut orig = String::new();
                        let mut cat = String::new();
                        let mut size = 0u64;
                        let mut ts = 0i64;
                        for line in meta_txt.lines() {
                            if let Some(v) = line.strip_prefix("id=") {
                                id = v.to_string();
                            } else if let Some(v) = line.strip_prefix("orig=") {
                                orig = v.to_string();
                            } else if let Some(v) = line.strip_prefix("cat=") {
                                cat = v.to_string();
                            } else if let Some(v) = line.strip_prefix("size=") {
                                size = v.parse().unwrap_or(0);
                            } else if let Some(v) = line.strip_prefix("ts=") {
                                ts = v.parse().unwrap_or(0);
                            }
                        }
                        entries.push(format!(
                            "{{\"id\":\"{}\",\"original_path\":\"{}\",\"category\":\"{}\",\"size_bytes\":{},\"ts_epoch\":{}}}",
                            json_escape(&id),
                            json_escape(&orig),
                            json_escape(&cat),
                            size,
                            ts
                        ));
                    }
                }
            }
        }
        format!("{{\"items\":[{}]}}", entries.join(","))
    }));
    into_c_string(res.unwrap_or_else(|_| "{\"items\":[]}".to_string()))
}

#[no_mangle]
pub extern "C" fn resik_restore_recovery_bin_json(ids_json: *const c_char) -> *mut c_char {
    let res = panic::catch_unwind(AssertUnwindSafe(|| {
        let raw = unsafe { c_str_to_string(ids_json) };
        let selected = extract_json_string_array(&raw, "ids")
            .map(|v| v.into_iter().collect::<HashSet<String>>());
        let restored = restore_recovery_bin_entries(&state_dir().join("recovery_bin"), selected.as_ref());
        format!("{{\"restored_count\":{}}}", restored)
    }));
    into_c_string(res.unwrap_or_else(|_| "{\"restored_count\":0}".to_string()))
}

#[no_mangle]
pub extern "C" fn resik_purge_recovery_bin_json(
    ids_json: *const c_char,
    expired_only: bool,
) -> *mut c_char {
    let res = panic::catch_unwind(AssertUnwindSafe(|| {
        let raw = unsafe { c_str_to_string(ids_json) };
        let selected = extract_json_string_array(&raw, "ids")
            .map(|v| v.into_iter().collect::<HashSet<String>>());
        let pol = load_policy_from_disk(&state_dir());
        let purged = purge_recovery_bin_entries(
            &state_dir().join("recovery_bin"),
            selected.as_ref(),
            expired_only,
            pol.recovery_retention_days,
            now_unix_sec(),
        );
        format!("{{\"purged_files\":{}}}", purged)
    }));
    into_c_string(res.unwrap_or_else(|_| "{\"purged_files\":0}".to_string()))
}

#[no_mangle]
pub extern "C" fn resik_run_cli(argc: c_int, argv: *const *const c_char) -> c_int {
    let res = panic::catch_unwind(AssertUnwindSafe(|| {
        let mut args = Vec::new();
        for i in 0..argc {
            let p = unsafe { *argv.offset(i as isize) };
            if !p.is_null() {
                args.push(unsafe { CStr::from_ptr(p).to_string_lossy().into_owned() });
            }
        }
        let cmd = args.get(1).map(String::as_str).unwrap_or("status");
        match cmd {
            "status" => {
                let ptr = resik_status_json();
                println!("{}", unsafe { c_str_to_string(ptr) });
                resik_free_string(ptr);
                0
            }
            "policy" => {
                let ptr = resik_get_policy_json();
                println!("{}", unsafe { c_str_to_string(ptr) });
                resik_free_string(ptr);
                0
            }
            "scan" | "breakdown" => {
                let root_arg = args.get(2).cloned();
                let ctx_json = match root_arg {
                    Some(r) => format!("{{\"roots\":[\"{}\"]}}", json_escape(&r)),
                    None => "{}".to_string(),
                };
                let c_ctx = CString::new(ctx_json).unwrap();
                let ptr = resik_scan_and_plan_json(c_ctx.as_ptr(), std::ptr::null());
                println!("{}", unsafe { c_str_to_string(ptr) });
                resik_free_string(ptr);
                0
            }
            "clean" => {
                let dry_run = !args.iter().any(|a| a == "--safe");
                let root_arg = args.iter().skip(2).find(|a| !a.starts_with("--")).cloned();
                let mut ctx = PackageContext::default();
                if let Some(r) = root_arg {
                    ctx.scan_roots = vec![PathBuf::from(r)];
                }
                let pol = load_policy_from_disk(&state_dir());
                let (plan, _) = run_unified_scan_and_plan(&pol, &ctx);
                let safe_ids: HashSet<String> = plan
                    .items
                    .iter()
                    .filter(|i| i.risk == RiskTier::Safe)
                    .map(|i| i.id.clone())
                    .collect();
                let rep = execute_validated_plan(
                    &plan,
                    Some(&safe_ids),
                    dry_run,
                    pol.recovery_bin_enabled,
                    &state_dir().join("recovery_bin"),
                    pol.recovery_quota_bytes,
                );
                println!(
                    "{{\"dry_run\":{},\"deleted_count\":{},\"quarantined_count\":{},\"freed_bytes\":{},\"skipped_toctou_count\":{},\"error_count\":{}}}",
                    rep.dry_run,
                    rep.deleted_count,
                    rep.quarantined_count,
                    rep.freed_bytes,
                    rep.skipped_toctou_count,
                    rep.error_count
                );
                0
            }
            "bin" | "recovery" => {
                let ptr = resik_list_recovery_bin_json();
                println!("{}", unsafe { c_str_to_string(ptr) });
                resik_free_string(ptr);
                0
            }
            "ota-prune" => {
                let dry_run = args.iter().any(|a| a == "--dry-run");
                let force = args.iter().any(|a| a == "--force");
                let rep = run_ota_state_prune(
                    Path::new("/data/system/packages.list"),
                    Path::new("/data/system/users"),
                    &state_dir().join("ota_prune.stamp"),
                    dry_run,
                    force,
                );
                println!(
                    "{{\"dry_run\":{},\"skipped_unchanged\":{},\"users_scanned\":{},\"removed_packages\":{},\"kept_packages\":{},\"bytes_saved\":{},\"errors\":{}}}",
                    rep.dry_run,
                    rep.skipped_unchanged,
                    rep.users_scanned,
                    rep.removed_packages,
                    rep.kept_packages,
                    rep.bytes_saved,
                    rep.errors
                );
                if rep.errors == 0 { 0 } else { 1 }
            }
            _ => {
                eprintln!("Usage: resik <status|policy|scan [root]|breakdown [root]|clean [--dry-run|--safe] [root]|bin|ota-prune [--dry-run] [--force]>");
                2
            }
        }
    }));
    res.unwrap_or(1)
}

// ============================================================================
// 9b. Pre-Boot OTA State Pruner (ARM64 NEON128 + HW SHA-256 Gated)
// ============================================================================

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct OtaPruneReport {
    pub dry_run: bool,
    pub skipped_unchanged: bool,
    pub users_scanned: usize,
    pub removed_packages: usize,
    pub kept_packages: usize,
    pub bytes_saved: u64,
    pub errors: usize,
}

/// Zero-copy ARM64 NEON128 parser for `/data/system/packages.list` returning
/// active package name byte slices borrowing directly from `bytes`.
fn parse_packages_list_slices(bytes: &[u8]) -> HashSet<&[u8]> {
    let mut out = HashSet::with_capacity(320);
    let mut pos = 0usize;
    let len = bytes.len();
    while pos < len {
        let line_end = match simd_find_byte(&bytes[pos..], b'\n') {
            Some(rel) => pos + rel,
            None => len,
        };
        let mut line = &bytes[pos..line_end];
        pos = if line_end < len { line_end + 1 } else { len };
        while let Some(&b) = line.first() {
            if b.is_ascii_whitespace() {
                line = &line[1..];
            } else {
                break;
            }
        }
        if line.is_empty() {
            continue;
        }
        let col_end = simd_find_packages_list_delim(line).unwrap_or(line.len());
        let pkg = &line[..col_end];
        if !pkg.is_empty() {
            out.insert(pkg);
        }
    }
    out
}

/// Extracts the `name="..."` attribute byte slice from a `<package ...>` opening tag
/// using NEON128 `simd_find_byte`.
#[inline]
fn extract_xml_name_attr(tag: &[u8]) -> Option<&[u8]> {
    let mut i = 0usize;
    while i + 6 < tag.len() {
        let rel = simd_find_byte(&tag[i..], b'=')?;
        let eq = i + rel;
        if eq >= 4 && &tag[eq - 4..eq] == b"name" {
            let before_ok = eq == 4 || tag[eq - 5].is_ascii_whitespace();
            if before_ok && eq + 1 < tag.len() && tag[eq + 1] == b'"' {
                let val_start = eq + 2;
                let q_rel = simd_find_byte(&tag[val_start..], b'"')?;
                return Some(&tag[val_start..val_start + q_rel]);
            }
        }
        i = eq + 1;
    }
    None
}

/// Single-pass NEON128 streaming filter for `app_idle_stats.xml`.
/// Returns `None` if the input is not plain-text XML (e.g. binary ABX), leaving it untouched.
/// Otherwise returns `Some((filtered_bytes, removed_count, kept_count))`.
pub fn prune_app_idle_xml_bytes(
    data: &[u8],
    active_pkgs: &HashSet<&[u8]>,
) -> Option<(Vec<u8>, usize, usize)> {
    // Safety check: must be plain-text XML, never binary ABX (`ABX\0`).
    let trimmed_start = data
        .iter()
        .position(|&b| !b.is_ascii_whitespace())
        .unwrap_or(data.len());
    if !data[trimmed_start..].starts_with(b"<?xml")
        && !data[trimmed_start..].starts_with(b"<packages")
    {
        return None;
    }

    let mut out = Vec::with_capacity(data.len());
    let mut copy_from = 0usize;
    let mut cursor = 0usize;
    let mut removed = 0usize;
    let mut kept = 0usize;

    while cursor < data.len() {
        let Some(rel_lt) = simd_find_byte(&data[cursor..], b'<') else {
            break;
        };
        let lt = cursor + rel_lt;
        if !data[lt..].starts_with(b"<package ") {
            cursor = lt + 1;
            continue;
        }
        let Some(rel_gt) = simd_find_byte(&data[lt..], b'>') else {
            return None; // Malformed XML: abort safely without modifying file.
        };
        let gt = lt + rel_gt;
        let tag_slice = &data[lt..=gt];
        let self_closing = gt > lt && data[gt - 1] == b'/';

        // Find end of the `<package>` element (either `/>` or matching `</package>`).
        let elem_end = if self_closing {
            gt + 1
        } else {
            let mut search = gt + 1;
            let mut found_close = None;
            while search < data.len() {
                let Some(c_rel) = simd_find_byte(&data[search..], b'<') else {
                    break;
                };
                let c_pos = search + c_rel;
                if data[c_pos..].starts_with(b"</package>") {
                    found_close = Some(c_pos + 10);
                    break;
                }
                search = c_pos + 1;
            }
            found_close?
        };

        let is_active = match extract_xml_name_attr(tag_slice) {
            Some(pkg) => active_pkgs.contains(pkg),
            None => true, // Unknown/unparsed tag: preserve defensively.
        };

        if is_active {
            kept += 1;
            cursor = elem_end;
        } else {
            removed += 1;
            // Rewind over leading spaces/tabs on the same line so no blank line remains.
            let mut line_start = lt;
            while line_start > copy_from && matches!(data[line_start - 1], b' ' | b'\t') {
                line_start -= 1;
            }
            out.extend_from_slice(&data[copy_from..line_start]);

            // Consume trailing CR/LF after the removed element.
            let mut next_pos = elem_end;
            if next_pos < data.len() && data[next_pos] == b'\r' {
                next_pos += 1;
            }
            if next_pos < data.len() && data[next_pos] == b'\n' {
                next_pos += 1;
            }
            copy_from = next_pos;
            cursor = next_pos;
        }
    }

    if removed > 0 {
        out.extend_from_slice(&data[copy_from..]);
    }
    Some((out, removed, kept))
}

/// Pre-boot OTA state pruner: validates `/data/system/packages.list` via ARMv8 HW SHA-256
/// stamp gate and atomically removes stale uninstalled `<package>` entries from every user's
/// `app_idle_stats.xml` using NEON128 zero-copy scanning.
pub fn run_ota_state_prune(
    packages_list_path: &Path,
    users_dir: &Path,
    stamp_path: &Path,
    dry_run: bool,
    force: bool,
) -> OtaPruneReport {
    use std::os::unix::fs::PermissionsExt;

    let mut report = OtaPruneReport {
        dry_run,
        ..Default::default()
    };

    let Ok(pkg_bytes) = fs::read(packages_list_path) else {
        return report;
    };
    if pkg_bytes.len() < 32 {
        return report;
    }

    let digest = Sha256::digest_hex(&pkg_bytes);
    if !force && !dry_run {
        if let Ok(prev) = fs::read_to_string(stamp_path) {
            if prev.trim() == digest {
                report.skipped_unchanged = true;
                return report;
            }
        }
    }

    let active_pkgs = parse_packages_list_slices(&pkg_bytes);
    // Safety floor: refuse to prune if packages.list looks truncated or empty.
    if active_pkgs.len() < 16 {
        return report;
    }

    let Ok(entries) = fs::read_dir(users_dir) else {
        return report;
    };

    for entry in entries.flatten() {
        let name = entry.file_name();
        let name_bytes = name.as_os_str().as_bytes();
        if name_bytes.is_empty() || !name_bytes.iter().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let xml_path = entry.path().join("app_idle_stats.xml");
        let Ok(meta) = fs::symlink_metadata(&xml_path) else {
            continue;
        };
        if !meta.file_type().is_file() {
            continue;
        }
        report.users_scanned += 1;

        let Ok(raw) = fs::read(&xml_path) else {
            report.errors += 1;
            continue;
        };
        let Some((filtered, removed, kept)) = prune_app_idle_xml_bytes(&raw, &active_pkgs) else {
            continue;
        };
        report.removed_packages += removed;
        report.kept_packages += kept;

        if removed == 0 {
            continue;
        }
        report.bytes_saved += raw.len().saturating_sub(filtered.len()) as u64;

        if dry_run {
            continue;
        }

        let tmp_path = entry.path().join("app_idle_stats.xml.resik.tmp");
        let write_ok = (|| -> std::io::Result<()> {
            let mut f = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&tmp_path)?;
            f.write_all(&filtered)?;
            f.sync_all()?;
            let mode = meta.mode() & 0o777;
            fs::set_permissions(&tmp_path, fs::Permissions::from_mode(if mode != 0 { mode } else { 0o600 }))?;
            if let Ok(c_tmp) = CString::new(tmp_path.as_os_str().as_bytes()) {
                unsafe {
                    let _ = chown(c_tmp.as_ptr(), meta.uid(), meta.gid());
                }
            }
            fs::rename(&tmp_path, &xml_path)?;
            Ok(())
        })();

        if write_ok.is_err() {
            let _ = fs::remove_file(&tmp_path);
            report.errors += 1;
        }
    }

    if !dry_run && report.errors == 0 {
        if let Some(parent) = stamp_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let tmp_stamp = stamp_path.with_extension("stamp.tmp");
        if fs::write(&tmp_stamp, format!("{digest}\n")).is_ok() {
            let _ = fs::rename(&tmp_stamp, stamp_path);
        }
    }

    report
}

// ============================================================================
// 10. Comprehensive Host Unit Test Suite (`resik_core_test` — 10 Tests)
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn make_temp_sandbox(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "resik_test_{}_{}_{}",
            tag,
            std::process::id(),
            now_unix_sec()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn test_sha256_fips_vectors() {
        assert_eq!(
            Sha256::digest_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            Sha256::digest_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn test_forbidden_paths_and_traversal_guards() {
        assert!(is_forbidden_or_unsafe_path(Path::new("/system/bin/sh")));
        assert!(is_forbidden_or_unsafe_path(Path::new("/vendor/lib64/hw")));
        assert!(is_forbidden_or_unsafe_path(Path::new("/data/system/packages.xml")));
        assert!(is_forbidden_or_unsafe_path(Path::new("/data/misc/vold/bench")));
        assert!(is_forbidden_or_unsafe_path(Path::new("/data/media/0/../system")));
        assert!(is_forbidden_or_unsafe_path(Path::new("/data/app/foo/base.apk.padat.tmp.1")));
        assert!(is_protected_game_data(Path::new(
            "/data/media/0/Android/data/com.miHoYo.GenshinImpact/files/il2cpp/Metadata/global-metadata.dat"
        )));
        assert!(is_protected_game_data(Path::new(
            "/data/media/0/Android/data/com.carxtech.sr/files/UnityCache/Shared/abc/__data"
        )));
        assert!(!is_protected_game_data(Path::new(
            "/data/data/com.android.chrome/cache/Cache/Cache_Data/abc"
        )));
        assert!(classify_app_cache_subpath(&["files".into(), "il2cpp".into(), "Metadata".into()]).is_none());
        assert!(classify_app_cache_subpath(&["files".into(), "UnityCache".into(), "Shared".into()]).is_none());
        assert!(classify_app_cache_subpath(&["cache".into(), "WebView".into()]).is_some());
        assert!(!is_forbidden_or_unsafe_path(Path::new(
            "/data/media/0/Android/data/com.example.app/cache/http.tmp"
        )));
    }

    #[test]
    fn test_strict_package_name_validation_rejects_common_folder_names() {
        assert!(!is_valid_android_package_name("apk"));
        assert!(!is_valid_android_package_name("fonts"));
        assert!(!is_valid_android_package_name("backups"));
        assert!(!is_valid_android_package_name("WhatsApp"));
        assert!(is_valid_android_package_name("com.whatsapp"));
        assert!(is_valid_android_package_name("org.yasvara.laras"));
    }

    #[test]
    fn test_unified_scan_app_cache_orphaned_data_and_symlink_loop() {
        let sandbox = make_temp_sandbox("unified");
        let installed_cache = sandbox.join("Android/data/com.installed.app/cache");
        let installed_db = sandbox.join("Android/data/com.installed.app/databases");
        let orphan_dir = sandbox.join("Android/data/com.uninstalled.deadgame/files");
        fs::create_dir_all(&installed_cache).unwrap();
        fs::create_dir_all(&installed_db).unwrap();
        fs::create_dir_all(&orphan_dir).unwrap();

        fs::write(installed_cache.join("shader.bin"), vec![0xAA; 8192]).unwrap();
        fs::write(installed_db.join("user.db"), vec![0xBB; 8192]).unwrap();
        fs::write(orphan_dir.join("level1.pak"), vec![0xCC; 16384]).unwrap();

        symlink(&sandbox, installed_cache.join("loop_link")).unwrap();

        let mut policy = ResikPolicy::default();
        policy.min_cache_age_secs = 0;
        let mut ctx = PackageContext::default();
        ctx.installed_packages.insert("com.installed.app".to_string());
        ctx.scan_roots = vec![sandbox.clone()];

        let (plan, _breakdown) = run_unified_scan_and_plan(&policy, &ctx);
        assert!(plan.items.iter().any(|i| i.category == CleanupCategory::AppCache
            && i.path.ends_with("shader.bin")));
        assert!(!plan.items.iter().any(|i| i.path.ends_with("user.db")));
        assert!(plan.items.iter().any(|i| i.category == CleanupCategory::OrphanedData
            && i.package_name == "com.uninstalled.deadgame"));

        let _ = fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn test_clutter_empty_folders_detection() {
        let sandbox = make_temp_sandbox("empty_dir");
        let empty_sub = sandbox.join("Misc/EmptyFolder");
        fs::create_dir_all(&empty_sub).unwrap();

        let policy = ResikPolicy::default();
        let mut ctx = PackageContext::default();
        ctx.scan_roots = vec![sandbox.clone()];

        let (plan, _) = run_unified_scan_and_plan(&policy, &ctx);
        assert!(plan
            .items
            .iter()
            .any(|i| i.category == CleanupCategory::ClutterAndTemp && i.is_dir && i.path == empty_sub));

        let _ = fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn test_exact_duplicates_five_stage_and_keeper_selection() {
        let sandbox = make_temp_sandbox("duplicates");
        let dcim = sandbox.join("DCIM/Camera");
        let download = sandbox.join("Download/nested/sub");
        fs::create_dir_all(&dcim).unwrap();
        fs::create_dir_all(&download).unwrap();

        let payload = vec![0x5A; 80 * 1024];
        let orig_file = dcim.join("IMG_0001.jpg");
        let copy_file = download.join("IMG_0001_copy.jpg");
        let diff_mid = download.join("IMG_0001_diff.jpg");

        fs::write(&orig_file, &payload).unwrap();
        fs::write(&copy_file, &payload).unwrap();

        let mut altered = payload.clone();
        altered[40 * 1024] ^= 0xFF;
        fs::write(&diff_mid, &altered).unwrap();

        let policy = ResikPolicy::default();
        let mut ctx = PackageContext::default();
        ctx.scan_roots = vec![sandbox.clone()];

        let (plan, _) = run_unified_scan_and_plan(&policy, &ctx);
        let dups: Vec<&PlanItem> = plan
            .items
            .iter()
            .filter(|i| i.category == CleanupCategory::ExactDuplicate)
            .collect();
        assert_eq!(dups.len(), 1);
        assert_eq!(dups[0].path, copy_file);
        assert_eq!(dups[0].keeper_path, orig_file.to_string_lossy());

        let _ = fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn test_custom_rule_and_wildcard_rejection() {
        let wildcard_rule = CustomRule {
            id: "r_bad".to_string(),
            label: "Bad Wildcard".to_string(),
            enabled: true,
            root_scope: "/data/media/0".to_string(),
            required_segment: "*".to_string(),
            extension: "zip".to_string(),
            min_age_secs: 0,
            min_size_bytes: 0,
        };
        assert!(!wildcard_rule.matches(Path::new("/data/media/0/Download/a.zip"), 1024, 0, 100));

        let safe_rule = CustomRule {
            id: "r_ok".to_string(),
            label: "Old ZIPs in Download".to_string(),
            enabled: true,
            root_scope: "/data/media/0".to_string(),
            required_segment: "Download".to_string(),
            extension: "zip".to_string(),
            min_age_secs: 3600,
            min_size_bytes: 512,
        };
        assert!(safe_rule.matches(Path::new("/data/media/0/Download/old.zip"), 2048, 0, 7200));
        assert!(!safe_rule.matches(Path::new("/data/media/0/Documents/keep.zip"), 2048, 0, 7200));
    }

    #[test]
    fn test_toctou_race_detection_and_recovery_bin_restore() {
        let sandbox = make_temp_sandbox("toctou");
        let cache_dir = sandbox.join("Android/data/com.installed.app/cache");
        let recovery_dir = sandbox.join(".resik_recovery");
        fs::create_dir_all(&cache_dir).unwrap();

        let f1 = cache_dir.join("stay_same.bin");
        let f2 = cache_dir.join("mutated_race.bin");
        fs::write(&f1, b"immutable_cache_payload_12345").unwrap();
        fs::write(&f2, b"initial_payload").unwrap();

        let mut policy = ResikPolicy::default();
        policy.min_cache_age_secs = 0;
        let mut ctx = PackageContext::default();
        ctx.installed_packages.insert("com.installed.app".to_string());
        ctx.scan_roots = vec![sandbox.clone()];

        let (plan, _) = run_unified_scan_and_plan(&policy, &ctx);
        assert_eq!(plan.items.len(), 2);

        // Simulate TOCTOU modification on f2 after scan
        fs::write(&f2, b"modified_after_scan_longer_payload_to_trigger_toctou_guard").unwrap();

        let rep = execute_validated_plan(&plan, None, false, true, &recovery_dir, DEFAULT_RECOVERY_QUOTA_BYTES);
        assert_eq!(rep.quarantined_count, 1);
        assert_eq!(rep.skipped_toctou_count, 1);
        assert!(!f1.exists());
        assert!(f2.exists());

        let restored = restore_recovery_bin_entries(&recovery_dir, None);
        assert_eq!(restored, 1);
        assert!(f1.exists());

        let _ = fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn test_recovery_bin_ttl_expiration_purge() {
        let sandbox = make_temp_sandbox("recovery_ttl");
        let recovery_dir = sandbox.join("recovery_bin");
        let f_fresh = sandbox.join("fresh.bin");
        fs::write(&f_fresh, b"fresh_data").unwrap();

        let eid = move_file_to_recovery_bin(&f_fresh, "item1", 10, "CLUTTER_TEMP", &recovery_dir).unwrap();
        let now = now_unix_sec();

        assert_eq!(purge_recovery_bin_entries(&recovery_dir, None, true, 7, now + 3600), 0);
        assert_eq!(
            purge_recovery_bin_entries(&recovery_dir, None, true, 7, now + 8 * 86_400),
            1
        );
        assert!(!recovery_dir.join(&eid).exists());

        let _ = fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn test_policy_and_activity_log_roundtrip_persistence() {
        let sandbox = make_temp_sandbox("policy_rt");
        let mut pol = ResikPolicy::default();
        pol.total_freed_bytes = 123_456;
        pol.activity_log.push(ActivityEntry {
            ts_epoch: 1_765_000_000,
            freed_bytes: 123_456,
            deleted_count: 4,
            quarantined_count: 2,
            dry_run: false,
        });
        save_policy_to_disk(&sandbox, &pol).unwrap();
        let loaded = load_policy_from_disk(&sandbox);
        assert_eq!(loaded.total_freed_bytes, 123_456);
        assert_eq!(loaded.activity_log.len(), 1);
        assert_eq!(loaded.activity_log[0].deleted_count, 4);
        assert_eq!(loaded.activity_log[0].quarantined_count, 2);

        let _ = fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn test_packages_list_parsing() {
        let sandbox = make_temp_sandbox("pkg_list");
        let list_path = sandbox.join("packages.list");
        fs::write(
            &list_path,
            "org.yasvara.laras 1000 0 /data/user/0/org.yasvara.laras platform:privapp 3003\n             com.whatsapp 10245 0 /data/user/0/com.whatsapp default:targetSdkVersion=35 3003\n             not_a_pkg 9999 0 /data/tmp none 0\n",
        )
        .unwrap();
        let pkgs = load_system_packages_list_set(&list_path);
        assert!(pkgs.contains("org.yasvara.laras"));
        assert!(pkgs.contains("com.whatsapp"));
        assert!(!pkgs.contains("not_a_pkg"));
        let _ = fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn test_json_parser_commas_and_escapes() {
        let mut pol = ResikPolicy::default();
        pol.protected_paths = vec![
            "/data/media/0/Music/Rock, Pop".to_string(),
            "/data/media/0/Docs/Note \"Final\" [2026]".to_string(),
        ];
        pol.custom_rules.push(CustomRule {
            id: "r1".to_string(),
            label: "Old [2026], Logs \"Test\"".to_string(),
            enabled: true,
            root_scope: "/data/media/0".to_string(),
            required_segment: "Download".to_string(),
            extension: "log".to_string(),
            min_age_secs: 60,
            min_size_bytes: 128,
        });
        let json = serialize_policy_json(&pol);
        let parsed = parse_policy_kv(&json);
        assert_eq!(parsed.protected_paths, pol.protected_paths);
        assert_eq!(parsed.custom_rules.len(), 1);
        assert_eq!(parsed.custom_rules[0].label, pol.custom_rules[0].label);
    }

    #[test]
    fn test_recovery_bin_quota_protects_review_items() {
        let sandbox = make_temp_sandbox("quota_review");
        let recovery_dir = sandbox.join(".resik_recovery");
        let f = sandbox.join("Download/dup_photo.jpg");
        fs::create_dir_all(f.parent().unwrap()).unwrap();
        fs::write(&f, vec![0x42; 4096]).unwrap();
        let meta = fs::symlink_metadata(&f).unwrap();
        let item = PlanItem {
            id: "dup_1".to_string(),
            path: f.clone(),
            category: CleanupCategory::ExactDuplicate,
            package_name: String::new(),
            reason: "Exact duplicate".to_string(),
            risk: RiskTier::Review,
            dev: meta.dev(),
            ino: meta.ino(),
            size_bytes: meta.size(),
            physical_bytes: meta.blocks().saturating_mul(512),
            mtime_sec: meta.mtime(),
            is_dir: false,
            keeper_path: "/data/media/0/DCIM/orig.jpg".to_string(),
        };
        let plan = CleanupPlan {
            created_epoch: now_unix_sec(),
            plan_digest: CleanupPlan::compute_digest(&[item.clone()]),
            scanned_files: 1,
            scanned_bytes: 4096,
            inaccessible_dirs: 0,
            duration_ms: 1,
            items: vec![item],
        };
        // Quota smaller than file size (1024 < 4096): REVIEW item MUST be preserved, not deleted!
        let rep = execute_validated_plan(&plan, None, false, true, &recovery_dir, 1024);
        assert_eq!(rep.deleted_count, 0);
        assert_eq!(rep.quarantined_count, 0);
        assert_eq!(rep.error_count, 1);
        assert!(f.exists());
        let _ = fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn test_storage_breakdown_no_double_counting() {
        let sandbox = make_temp_sandbox("breakdown_sum");
        let cache_dir = sandbox.join("Android/data/com.example.app/cache");
        let media_dir = sandbox.join("Pictures");
        fs::create_dir_all(&cache_dir).unwrap();
        fs::create_dir_all(&media_dir).unwrap();
        fs::write(cache_dir.join("cached.jpg"), vec![1u8; 2000]).unwrap();
        fs::write(media_dir.join("photo.jpg"), vec![2u8; 3000]).unwrap();

        let mut policy = ResikPolicy::default();
        policy.min_cache_age_secs = 0;
        let mut ctx = PackageContext::default();
        ctx.installed_packages.insert("com.example.app".to_string());
        ctx.scan_roots = vec![sandbox.clone()];

        let (_, b) = run_unified_scan_and_plan(&policy, &ctx);
        assert_eq!(b.app_cache_bytes, 2000);
        assert_eq!(b.media_bytes, 3000);
        assert_eq!(
            b.app_cache_bytes + b.media_bytes + b.archive_apk_bytes + b.document_bytes + b.other_bytes,
            b.total_measured_bytes
        );
        let _ = fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn test_persistent_plan_survives_idle_daemon_exit() {
        let sandbox = make_temp_sandbox("plan_persist");
        let cache_dir = sandbox.join("Android/data/com.example.app/cache");
        fs::create_dir_all(&cache_dir).unwrap();
        let f = cache_dir.join("tile.bin");
        fs::write(&f, vec![0x77; 2048]).unwrap();

        let mut policy = ResikPolicy::default();
        policy.min_cache_age_secs = 0;
        let mut ctx = PackageContext::default();
        ctx.installed_packages.insert("com.example.app".to_string());
        ctx.scan_roots = vec![sandbox.clone()];

        let (plan, _) = run_unified_scan_and_plan(&policy, &ctx);
        assert_eq!(plan.items.len(), 1);
        save_plan_to_disk(&sandbox, &plan).unwrap();

        let reloaded = load_plan_from_disk(&sandbox).expect("reloaded plan");
        assert_eq!(reloaded.plan_digest, plan.plan_digest);
        assert_eq!(reloaded.items.len(), 1);
        assert_eq!(reloaded.items[0].ino, plan.items[0].ino);

        let _ = fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn test_binder_json_payload_cap_prevents_overflow() {
        let mut items = Vec::new();
        for i in 0..4000u64 {
            items.push(PlanItem {
                id: format!("cache_1_{:x}", i),
                path: PathBuf::from(format!("/data/media/0/Android/data/com.example.app/cache/item_{}.bin", i)),
                category: CleanupCategory::AppCache,
                package_name: "com.example.app".to_string(),
                reason: "Application temporary cache (cache/)".to_string(),
                risk: RiskTier::Safe,
                dev: 1,
                ino: i + 100,
                size_bytes: 1024 + i,
                physical_bytes: 4096,
                mtime_sec: 1_700_000_000,
                is_dir: false,
                keeper_path: String::new(),
            });
        }
        let plan = CleanupPlan {
            created_epoch: 1_700_000_000,
            plan_digest: CleanupPlan::compute_digest(&items),
            scanned_files: 4000,
            scanned_bytes: 4000 * 2048,
            inaccessible_dirs: 0,
            duration_ms: 10,
            items,
        };
        let json = serialize_plan_json(&plan, &StorageBreakdown::default());
        assert!(json.len() <= MAX_BINDER_JSON_BYTES + 2048);
        assert!(extract_json_u64(&json, "omitted_items", 0) > 0);
    }

    #[test]
    fn test_modern_webview_and_app_rollups() {
        let sandbox = make_temp_sandbox("webview_rollups");
        let wv = sandbox.join("Android/data/com.browser.app/app_webview/Default/Code Cache");
        let glide = sandbox.join("Android/data/com.social.app/files/image_manager_disk_cache");
        fs::create_dir_all(&wv).unwrap();
        fs::create_dir_all(&glide).unwrap();
        fs::write(wv.join("js.bin"), vec![0x11; 5000]).unwrap();
        fs::write(glide.join("img.0"), vec![0x22; 9000]).unwrap();

        let mut policy = ResikPolicy::default();
        policy.min_cache_age_secs = 0;
        let mut ctx = PackageContext::default();
        ctx.installed_packages.insert("com.browser.app".to_string());
        ctx.installed_packages.insert("com.social.app".to_string());
        ctx.scan_roots = vec![sandbox.clone()];

        let (plan, breakdown) = run_unified_scan_and_plan(&policy, &ctx);
        assert_eq!(plan.items.len(), 2);
        assert_eq!(breakdown.app_rollups.len(), 2);
        assert_eq!(breakdown.app_rollups[0].0, "com.social.app");
        assert_eq!(breakdown.app_rollups[0].1, 9000);

        let _ = fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn test_ota_prune_neon_xml_and_stamp_gate() {
        let sandbox = make_temp_sandbox("ota_prune");
        let pkg_list = sandbox.join("packages.list");
        let users_dir = sandbox.join("users");
        let u0 = users_dir.join("0");
        let stamp = sandbox.join("ota_prune.stamp");
        fs::create_dir_all(&u0).unwrap();

        let mut list_content = String::new();
        for i in 0..16 {
            list_content.push_str(&format!(
                "com.yasvara.pkg{i} 100{i} 0 /data/user/0/com.yasvara.pkg{i} default 0 0 1 1 @system\n"
            ));
        }
        list_content.push_str("com.google.android.youtube 10196 0 /data/user/0/com.google.android.youtube default 0 0 1 1 @vending\n");
        list_content.push_str("com.google.android.trichromelibrary_699813532 10197 0 /data/user/0/t default 0 0 1 1 @vending\n");
        fs::write(&pkg_list, &list_content).unwrap();

        let xml_path = u0.join("app_idle_stats.xml");
        let sample_xml = concat!(
            "<?xml version='1.0' encoding='utf-8' standalone='yes' ?>\n",
            "<packages version=\"1\">\n",
            "    <package name=\"com.yasvara.pkg0\" elapsedIdleTime=\"100\" />\n",
            "    <package name=\"org.lineageos.camelot\" elapsedIdleTime=\"200\" />\n",
            "    <package name=\"com.google.android.youtube\" elapsedIdleTime=\"300\">\n",
            "        <expiryTimes>\n",
            "            <item bucket=\"10\" expiry=\"999\" />\n",
            "        </expiryTimes>\n",
            "    </package>\n",
            "    <package name=\"com.qti.phone\" elapsedIdleTime=\"400\">\n",
            "        <expiryTimes>\n",
            "            <item bucket=\"40\" expiry=\"888\" />\n",
            "        </expiryTimes>\n",
            "    </package>\n",
            "    <package name=\"com.google.android.trichromelibrary_699813532\" elapsedIdleTime=\"500\" />\n",
            "</packages>\n",
        );
        fs::write(&xml_path, sample_xml).unwrap();

        // 1. Dry-run reports 2 stale packages without mutating file or writing stamp.
        let dry = run_ota_state_prune(&pkg_list, &users_dir, &stamp, true, false);
        assert!(!dry.skipped_unchanged);
        assert_eq!(dry.removed_packages, 2);
        assert_eq!(dry.kept_packages, 3);
        assert!(!stamp.exists());

        // 2. Real run prunes both self-closing & multi-line stale blocks and writes stamp.
        let live = run_ota_state_prune(&pkg_list, &users_dir, &stamp, false, false);
        assert!(!live.skipped_unchanged);
        assert_eq!(live.removed_packages, 2);
        assert_eq!(live.kept_packages, 3);
        assert_eq!(live.errors, 0);
        assert!(live.bytes_saved > 0);
        let cleaned = fs::read_to_string(&xml_path).unwrap();
        assert!(cleaned.contains("com.yasvara.pkg0"));
        assert!(cleaned.contains("com.google.android.youtube"));
        assert!(cleaned.contains("com.google.android.trichromelibrary_699813532"));
        assert!(!cleaned.contains("org.lineageos.camelot"));
        assert!(!cleaned.contains("com.qti.phone"));

        // 3. Second run with unchanged packages.list hits SHA-256 stamp gate (0 work).
        let skip = run_ota_state_prune(&pkg_list, &users_dir, &stamp, false, false);
        assert!(skip.skipped_unchanged);
        assert_eq!(skip.users_scanned, 0);

        // 4. Binary ABX / non-XML file is safely skipped without modification.
        let u10 = users_dir.join("10");
        fs::create_dir_all(&u10).unwrap();
        let abx_path = u10.join("app_idle_stats.xml");
        let abx_bytes = b"ABX\0\x01\x02\x03not_xml";
        fs::write(&abx_path, abx_bytes).unwrap();
        let forced = run_ota_state_prune(&pkg_list, &users_dir, &stamp, false, true);
        assert_eq!(forced.errors, 0);
        assert_eq!(fs::read(&abx_path).unwrap(), abx_bytes);

        let _ = fs::remove_dir_all(&sandbox);
    }
}
