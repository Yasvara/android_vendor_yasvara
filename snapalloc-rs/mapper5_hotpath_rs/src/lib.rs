// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! `#![no_std]` zero-allocation ARMv9.2-A hotpath for `mapper.qti.so` (AIMapper v5).
//!
//! Designed for SM8735 / Snapdragon 8s Gen 4 (`cortex-a720`, ARMv9.2-A):
//! - Strictly 0 SVE/SVE2, 0 runtime `getauxval`, 0 heap allocations.
//! - Hardware Castagnoli CRC32C (`__crc32cb`/`__crc32ch`/`__crc32cw`/`__crc32cd`)
//!   for O(1) `AIMapper_MetadataType` namespace + value dispatch.
//! - ARM64 NEON (`core::arch::aarch64`) 16B/64B string comparison and payload copy.
//! - Strict bounds-checked AIMapper v5 `StandardMetadata` binary wire encode/decode
//!   for `BUFFER_ID`, `NAME`, `WIDTH`, `HEIGHT`, `LAYER_COUNT`, `PIXEL_FORMAT_REQUESTED`,
//!   `PIXEL_FORMAT_FOURCC`, `PIXEL_FORMAT_MODIFIER`, `USAGE`, `ALLOCATION_SIZE`,
//!   `PROTECTED_CONTENT`, `DATASPACE`, `BLEND_MODE`, `STRIDE`, `CROP`, and `PLANE_LAYOUTS`.

#![cfg_attr(feature = "standalone", no_std)]
#![allow(clippy::missing_safety_doc)]

use core::ffi::c_char;
use core::ptr;
use core::slice;

// ---------------------------------------------------------------------------
// Panic handler for standalone `#![no_std]` staticlib
// ---------------------------------------------------------------------------

#[cfg(all(feature = "standalone", not(test)))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    extern "C" {
        fn abort() -> !;
    }
    unsafe { abort() }
}

// ---------------------------------------------------------------------------
// AIMapper v5 ABI Constants
// ---------------------------------------------------------------------------

pub const AIMAPPER_ERROR_NONE: i32 = 0;
pub const AIMAPPER_ERROR_BAD_DESCRIPTOR: i32 = 1;
pub const AIMAPPER_ERROR_BAD_BUFFER: i32 = 2;
pub const AIMAPPER_ERROR_BAD_VALUE: i32 = 3;
pub const AIMAPPER_ERROR_NO_RESOURCES: i32 = 5;
pub const AIMAPPER_ERROR_UNSUPPORTED: i32 = 7;

pub const META_DOMAIN_UNKNOWN: u32 = 0;
pub const META_DOMAIN_STANDARD: u32 = 1;
pub const META_DOMAIN_VENDOR_QTI: u32 = 2;

/// StandardMetadataType enum values (from `StandardMetadataType.aidl`).
pub const STD_META_BUFFER_ID: i64 = 1;
pub const STD_META_NAME: i64 = 2;
pub const STD_META_WIDTH: i64 = 3;
pub const STD_META_HEIGHT: i64 = 4;
pub const STD_META_LAYER_COUNT: i64 = 5;
pub const STD_META_PIXEL_FORMAT_REQUESTED: i64 = 6;
pub const STD_META_PIXEL_FORMAT_FOURCC: i64 = 7;
pub const STD_META_PIXEL_FORMAT_MODIFIER: i64 = 8;
pub const STD_META_USAGE: i64 = 9;
pub const STD_META_ALLOCATION_SIZE: i64 = 10;
pub const STD_META_PROTECTED_CONTENT: i64 = 11;
pub const STD_META_COMPRESSION: i64 = 12;
pub const STD_META_INTERLACED: i64 = 13;
pub const STD_META_CHROMA_SITING: i64 = 14;
pub const STD_META_PLANE_LAYOUTS: i64 = 15;
pub const STD_META_CROP: i64 = 16;
pub const STD_META_DATASPACE: i64 = 17;
pub const STD_META_BLEND_MODE: i64 = 18;
pub const STD_META_SMPTE2086: i64 = 19;
pub const STD_META_CTA861_3: i64 = 20;
pub const STD_META_SMPTE2094_40: i64 = 21;
pub const STD_META_SMPTE2094_10: i64 = 22;
pub const STD_META_STRIDE: i64 = 23;
pub const STD_META_SMPTE2094_50: i64 = 24;

pub const STANDARD_METADATA_NAME: &[u8] =
    b"android.hardware.graphics.common.StandardMetadataType";
pub const VENDOR_QTI_METADATA_NAME: &[u8] = b"QTI";

/// AIMapper v5 StandardMetadata wire header size:
/// `int64_t(53) + 53 bytes ("android.hardware.graphics.common.StandardMetadataType") + int64_t(type)`
pub const STANDARD_HEADER_SIZE: usize = 8 + STANDARD_METADATA_NAME.len() + 8;

/// Maximum metadata namespace length we scan before rejecting as unknown.
const MAX_NAMESPACE_SCAN_LEN: usize = 64;

// ---------------------------------------------------------------------------
// FFI Structs
// ---------------------------------------------------------------------------

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct YasvaraMapperRect {
    pub left: i32,
    pub top: i32,
    pub right: i32,
    pub bottom: i32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct YasvaraPlaneLayoutComponent {
    pub type_name: *const u8,
    pub type_name_len: usize,
    pub type_value: i64,
    pub offset_in_bits: i64,
    pub size_in_bits: i64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct YasvaraPlaneLayout {
    pub components: *const YasvaraPlaneLayoutComponent,
    pub num_components: usize,
    pub offset_in_bytes: i64,
    pub sample_increment_in_bits: i64,
    pub stride_in_bytes: i64,
    pub width_in_samples: i64,
    pub height_in_samples: i64,
    pub total_size_in_bytes: i64,
    pub horizontal_subsampling: i64,
    pub vertical_subsampling: i64,
}

// ---------------------------------------------------------------------------
// Compile-Time & Hardware Castagnoli CRC32C (0x82F6_3B78)
// ---------------------------------------------------------------------------

const CRC32C_POLY: u32 = 0x82F6_3B78;

const fn make_crc32c_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut j = 0;
        while j < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ CRC32C_POLY;
            } else {
                crc >>= 1;
            }
            j += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

const CRC32C_TABLE: [u32; 256] = make_crc32c_table();

/// Compile-time Castagnoli CRC32C (matches ARMv8 `__crc32c*` bit-for-bit).
pub const fn crc32c_const(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    let mut i = 0usize;
    while i < data.len() {
        let idx = ((crc ^ data[i] as u32) & 0xFF) as usize;
        crc = (crc >> 8) ^ CRC32C_TABLE[idx];
        i += 1;
    }
    !crc
}

const CRC32C_STANDARD_NAME: u32 = crc32c_const(STANDARD_METADATA_NAME);
const CRC32C_VENDOR_QTI_NAME: u32 = crc32c_const(VENDOR_QTI_METADATA_NAME);

/// Hardware-accelerated Castagnoli CRC32C with zero runtime `getauxval`.
///
/// On `aarch64` with `+crc` (guaranteed by `yasvara_hw_rust_defaults`), compiles
/// directly to `crc32cx`/`crc32cw`/`crc32ch`/`crc32cb` instructions.
#[inline]
pub fn crc32c_hw(seed: u32, data: &[u8]) -> u32 {
    #[cfg(all(target_arch = "aarch64", target_feature = "crc"))]
    {
        // SAFETY: `target_feature = "crc"` is statically enabled at compile time.
        unsafe { crc32c_aarch64(seed, data) }
    }
    #[cfg(not(all(target_arch = "aarch64", target_feature = "crc")))]
    {
        crc32c_scalar(seed, data)
    }
}

#[inline]
pub fn crc32c_scalar(seed: u32, data: &[u8]) -> u32 {
    let mut crc = !seed;
    for &b in data {
        let idx = ((crc ^ b as u32) & 0xFF) as usize;
        crc = (crc >> 8) ^ CRC32C_TABLE[idx];
    }
    !crc
}

#[cfg(all(target_arch = "aarch64", target_feature = "crc"))]
#[inline]
unsafe fn crc32c_aarch64(seed: u32, data: &[u8]) -> u32 {
    use core::arch::aarch64::{__crc32cb, __crc32cd, __crc32ch, __crc32cw};

    let mut crc = !seed;
    let mut ptr = data.as_ptr();
    let mut rem = data.len();

    while rem >= 8 {
        let v = ptr::read_unaligned(ptr as *const u64);
        crc = __crc32cd(crc, v);
        ptr = ptr.add(8);
        rem -= 8;
    }
    if rem >= 4 {
        let v = ptr::read_unaligned(ptr as *const u32);
        crc = __crc32cw(crc, v);
        ptr = ptr.add(4);
        rem -= 4;
    }
    if rem >= 2 {
        let v = ptr::read_unaligned(ptr as *const u16);
        crc = __crc32ch(crc, v);
        ptr = ptr.add(2);
        rem -= 2;
    }
    if rem == 1 {
        crc = __crc32cb(crc, *ptr);
    }
    !crc
}

/// Mixes a 64-bit metadata value into a CRC32C state via `__crc32cd` (or scalar fallback).
#[inline]
fn crc32c_u64(seed: u32, val: u64) -> u32 {
    #[cfg(all(target_arch = "aarch64", target_feature = "crc"))]
    {
        unsafe { !core::arch::aarch64::__crc32cd(!seed, val) }
    }
    #[cfg(not(all(target_arch = "aarch64", target_feature = "crc")))]
    {
        crc32c_scalar(seed, &val.to_le_bytes())
    }
}

// ---------------------------------------------------------------------------
// ARM64 NEON Fast Byte Comparison & Payload Copy
// ---------------------------------------------------------------------------

/// NEON-accelerated exact slice equality (16B vectors on ARM64, scalar fallback on host).
#[inline]
pub fn neon_bytes_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    {
        // SAFETY: `target_feature = "neon"` is statically enabled at compile time,
        // and `a.len() == b.len()` is verified above.
        unsafe { neon_bytes_eq_aarch64(a.as_ptr(), b.as_ptr(), a.len()) }
    }
    #[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
    {
        a == b
    }
}

#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
#[inline]
unsafe fn neon_bytes_eq_aarch64(mut a: *const u8, mut b: *const u8, mut len: usize) -> bool {
    use core::arch::aarch64::{vceqq_u8, vld1q_u8, vminvq_u8};

    while len >= 16 {
        let va = vld1q_u8(a);
        let vb = vld1q_u8(b);
        if vminvq_u8(vceqq_u8(va, vb)) == 0 {
            return false;
        }
        a = a.add(16);
        b = b.add(16);
        len -= 16;
    }
    while len >= 8 {
        if ptr::read_unaligned(a as *const u64) != ptr::read_unaligned(b as *const u64) {
            return false;
        }
        a = a.add(8);
        b = b.add(8);
        len -= 8;
    }
    while len > 0 {
        if *a != *b {
            return false;
        }
        a = a.add(1);
        b = b.add(1);
        len -= 1;
    }
    true
}

/// NEON-accelerated non-overlapping copy (64B unrolled + 16B + scalar tail on ARM64).
#[inline]
pub unsafe fn neon_copy_nonoverlapping(dst: *mut u8, src: *const u8, len: usize) {
    if len == 0 || dst.is_null() || src.is_null() {
        return;
    }
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    {
        use core::arch::aarch64::{vld1q_u8, vst1q_u8};

        let mut d = dst;
        let mut s = src;
        let mut rem = len;

        while rem >= 64 {
            let v0 = vld1q_u8(s);
            let v1 = vld1q_u8(s.add(16));
            let v2 = vld1q_u8(s.add(32));
            let v3 = vld1q_u8(s.add(48));
            vst1q_u8(d, v0);
            vst1q_u8(d.add(16), v1);
            vst1q_u8(d.add(32), v2);
            vst1q_u8(d.add(48), v3);
            s = s.add(64);
            d = d.add(64);
            rem -= 64;
        }
        while rem >= 16 {
            let v = vld1q_u8(s);
            vst1q_u8(d, v);
            s = s.add(16);
            d = d.add(16);
            rem -= 16;
        }
        if rem > 0 {
            ptr::copy_nonoverlapping(s, d, rem);
        }
    }
    #[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
    {
        ptr::copy_nonoverlapping(src, dst, len);
    }
}

/// Bounded C-string scan up to `max_len` bytes (returns `None` if no NUL within `max_len`).
#[inline]
unsafe fn cstr_bounded<'a>(ptr: *const c_char, max_len: usize) -> Option<&'a [u8]> {
    if ptr.is_null() {
        return None;
    }
    let bytes = ptr as *const u8;
    let mut len = 0usize;
    while len < max_len {
        if *bytes.add(len) == 0 {
            return Some(slice::from_raw_parts(bytes, len));
        }
        len += 1;
    }
    None
}

// ---------------------------------------------------------------------------
// O(1) AIMapper_MetadataType Namespace Classification
// ---------------------------------------------------------------------------

/// Classifies an `AIMapper_MetadataType` namespace byte slice in O(1) using
/// length fast-reject + HW CRC32C + NEON exact match verification.
#[inline]
pub fn classify_metadata_namespace(name: &[u8]) -> u32 {
    match name.len() {
        3 => {
            if crc32c_hw(0, name) == CRC32C_VENDOR_QTI_NAME
                && neon_bytes_eq(name, VENDOR_QTI_METADATA_NAME)
            {
                META_DOMAIN_VENDOR_QTI
            } else {
                META_DOMAIN_UNKNOWN
            }
        }
        53 => {
            if crc32c_hw(0, name) == CRC32C_STANDARD_NAME
                && neon_bytes_eq(name, STANDARD_METADATA_NAME)
            {
                META_DOMAIN_STANDARD
            } else {
                META_DOMAIN_UNKNOWN
            }
        }
        _ => META_DOMAIN_UNKNOWN,
    }
}

/// Returns true if `standard_type` is within the valid `StandardMetadataType` enum range.
#[inline]
pub const fn is_supported_standard_type(standard_type: i64) -> bool {
    standard_type >= STD_META_BUFFER_ID && standard_type <= STD_META_SMPTE2094_50
}

/// Returns true if `standard_type` is settable per AIMapper v5 / QtiMapper5.
#[inline]
pub const fn is_settable_standard_type(standard_type: i64) -> bool {
    matches!(
        standard_type,
        STD_META_CROP
            | STD_META_DATASPACE
            | STD_META_BLEND_MODE
            | STD_META_SMPTE2086
            | STD_META_CTA861_3
            | STD_META_SMPTE2094_40
            | STD_META_SMPTE2094_10
            | STD_META_SMPTE2094_50
    )
}

/// Returns true if `standard_type` is an `std::optional<...>` HDR type that accepts
/// an empty/null payload to clear the value.
#[inline]
pub const fn is_optional_standard_type(standard_type: i64) -> bool {
    matches!(
        standard_type,
        STD_META_SMPTE2086
            | STD_META_CTA861_3
            | STD_META_SMPTE2094_40
            | STD_META_SMPTE2094_10
            | STD_META_SMPTE2094_50
    )
}

// ---------------------------------------------------------------------------
// Zero-Alloc AIMapper v5 StandardMetadata Wire Writer / Reader
// ---------------------------------------------------------------------------

struct WireWriter<'a> {
    dest: Option<&'a mut [u8]>,
    offset: usize,
    desired: usize,
    overflowed: bool,
}

impl<'a> WireWriter<'a> {
    #[inline]
    fn new(dest: Option<&'a mut [u8]>) -> Self {
        Self {
            dest,
            offset: 0,
            desired: 0,
            overflowed: false,
        }
    }

    #[inline]
    fn write_bytes(&mut self, bytes: &[u8]) {
        if self.overflowed {
            return;
        }
        match self.desired.checked_add(bytes.len()) {
            Some(next) if next <= i32::MAX as usize => self.desired = next,
            _ => {
                self.overflowed = true;
                self.dest = None;
                return;
            }
        }
        if let Some(buf) = self.dest.as_mut() {
            if let Some(end) = self.offset.checked_add(bytes.len()) {
                if end <= buf.len() {
                    // SAFETY: `self.offset + bytes.len() <= buf.len()` verified above.
                    unsafe {
                        neon_copy_nonoverlapping(
                            buf.as_mut_ptr().add(self.offset),
                            bytes.as_ptr(),
                            bytes.len(),
                        );
                    }
                    self.offset = end;
                    return;
                }
            }
            // Buffer too short: stop writing further bytes, keep tracking `desired`.
            self.dest = None;
        }
    }

    #[inline]
    fn write_i64(&mut self, v: i64) {
        self.write_bytes(&v.to_le_bytes());
    }

    #[inline]
    fn write_u64(&mut self, v: u64) {
        self.write_bytes(&v.to_le_bytes());
    }

    #[inline]
    fn write_i32(&mut self, v: i32) {
        self.write_bytes(&v.to_le_bytes());
    }

    #[inline]
    fn write_u32(&mut self, v: u32) {
        self.write_bytes(&v.to_le_bytes());
    }

    #[inline]
    fn write_standard_header(&mut self, standard_type: i64) {
        self.write_i64(STANDARD_METADATA_NAME.len() as i64);
        self.write_bytes(STANDARD_METADATA_NAME);
        self.write_i64(standard_type);
    }

    #[inline]
    fn finish(self) -> i32 {
        if self.overflowed {
            -AIMAPPER_ERROR_BAD_VALUE
        } else {
            self.desired as i32
        }
    }
}

struct WireReader<'a> {
    src: &'a [u8],
    offset: usize,
}

impl<'a> WireReader<'a> {
    #[inline]
    fn new(src: &'a [u8]) -> Self {
        Self { src, offset: 0 }
    }

    #[inline]
    fn read_bytes(&mut self, len: usize) -> Option<&'a [u8]> {
        let end = self.offset.checked_add(len)?;
        if end > self.src.len() {
            return None;
        }
        let slice = &self.src[self.offset..end];
        self.offset = end;
        Some(slice)
    }

    #[inline]
    fn read_i64(&mut self) -> Option<i64> {
        let b = self.read_bytes(8)?;
        Some(i64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    #[inline]
    fn read_u64(&mut self) -> Option<u64> {
        let b = self.read_bytes(8)?;
        Some(u64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    #[inline]
    fn read_i32(&mut self) -> Option<i32> {
        let b = self.read_bytes(4)?;
        Some(i32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    #[inline]
    fn read_u32(&mut self) -> Option<u32> {
        let b = self.read_bytes(4)?;
        Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    #[inline]
    fn read_string_bytes(&mut self) -> Option<&'a [u8]> {
        let raw_len = self.read_i64()?;
        if raw_len < 0 {
            return None;
        }
        let len = usize::try_from(raw_len).ok()?;
        self.read_bytes(len)
    }

    #[inline]
    fn check_standard_header(&mut self, expected_standard_type: i64) -> bool {
        let Some(name) = self.read_string_bytes() else {
            return false;
        };
        if classify_metadata_namespace(name) != META_DOMAIN_STANDARD {
            return false;
        }
        matches!(self.read_i64(), Some(v) if v == expected_standard_type)
    }
}

/// Safe helper to build an optional mutable output slice from raw FFI `(dest, dest_size)`.
#[inline]
unsafe fn opt_out_slice<'a>(dest: *mut u8, dest_size: usize) -> Option<&'a mut [u8]> {
    if dest.is_null() || dest_size == 0 {
        None
    } else {
        Some(slice::from_raw_parts_mut(dest, dest_size))
    }
}

// ---------------------------------------------------------------------------
// Extern "C" FFI Exports
// ---------------------------------------------------------------------------

#[no_mangle]
pub unsafe extern "C" fn yasvara_mapper5_crc32c(data: *const u8, len: usize) -> u32 {
    if data.is_null() || len == 0 {
        return crc32c_hw(0, &[]);
    }
    crc32c_hw(0, slice::from_raw_parts(data, len))
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_mapper5_dispatch_key(name: *const c_char, value: i64) -> u64 {
    let name_crc = match cstr_bounded(name, MAX_NAMESPACE_SCAN_LEN) {
        Some(bytes) => crc32c_hw(0, bytes),
        None => 0,
    };
    let val_crc = crc32c_u64(name_crc, value as u64);
    ((name_crc as u64) << 32) | (val_crc as u64)
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_mapper5_classify_metadata_type(
    name: *const c_char,
    _value: i64,
) -> u32 {
    match cstr_bounded(name, MAX_NAMESPACE_SCAN_LEN) {
        Some(bytes) => classify_metadata_namespace(bytes),
        None => META_DOMAIN_UNKNOWN,
    }
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_mapper5_is_standard_metadata(name: *const c_char) -> bool {
    yasvara_mapper5_classify_metadata_type(name, 0) == META_DOMAIN_STANDARD
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_mapper5_is_vendor_qti_metadata(name: *const c_char) -> bool {
    yasvara_mapper5_classify_metadata_type(name, 0) == META_DOMAIN_VENDOR_QTI
}

#[no_mangle]
pub extern "C" fn yasvara_mapper5_is_supported_standard_type(standard_type: i64) -> bool {
    is_supported_standard_type(standard_type)
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_mapper5_neon_streq(
    a: *const u8,
    b: *const u8,
    len: usize,
) -> bool {
    if len == 0 {
        return true;
    }
    if a.is_null() || b.is_null() {
        return false;
    }
    neon_bytes_eq(slice::from_raw_parts(a, len), slice::from_raw_parts(b, len))
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_mapper5_neon_memcpy(
    dst: *mut u8,
    src: *const u8,
    len: usize,
) -> usize {
    if dst.is_null() || src.is_null() || len == 0 {
        return 0;
    }
    neon_copy_nonoverlapping(dst, src, len);
    len
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_mapper5_copy_bounded(
    dst: *mut u8,
    dst_cap: usize,
    src: *const u8,
    src_len: usize,
) -> i32 {
    let Ok(required) = i32::try_from(src_len) else {
        return -AIMAPPER_ERROR_BAD_VALUE;
    };
    if src_len == 0 {
        return 0;
    }
    if src.is_null() {
        return -AIMAPPER_ERROR_BAD_VALUE;
    }
    if dst.is_null() || dst_cap < src_len {
        return required;
    }
    neon_copy_nonoverlapping(dst, src, src_len);
    required
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_mapper5_copy_name_bounded(
    dst: *mut u8,
    dst_cap: usize,
    src: *const u8,
    src_len: usize,
) -> usize {
    if dst.is_null() || dst_cap == 0 {
        return 0;
    }
    let max_copy = dst_cap - 1;
    let copy_len = if src.is_null() {
        0
    } else if src_len < max_copy {
        src_len
    } else {
        max_copy
    };
    if copy_len > 0 {
        neon_copy_nonoverlapping(dst, src, copy_len);
    }
    *dst.add(copy_len) = 0;
    copy_len
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_mapper5_strnlen_bounded(buf: *const u8, max_len: usize) -> usize {
    if buf.is_null() || max_len == 0 {
        return 0;
    }
    let mut i = 0usize;
    while i < max_len {
        if *buf.add(i) == 0 {
            return i;
        }
        i += 1;
    }
    max_len
}

#[no_mangle]
pub extern "C" fn yasvara_mapper5_check_vendor_get_size(
    expected_size: usize,
    out_data_size: usize,
    out_data: *const core::ffi::c_void,
) -> i32 {
    if expected_size == 0 {
        return -AIMAPPER_ERROR_UNSUPPORTED;
    }
    let Ok(expected_i32) = i32::try_from(expected_size) else {
        return -AIMAPPER_ERROR_BAD_VALUE;
    };
    if out_data.is_null() || expected_size != out_data_size {
        return expected_i32;
    }
    0
}

#[no_mangle]
pub extern "C" fn yasvara_mapper5_check_vendor_set_size(
    expected_size: usize,
    metadata_size: usize,
    metadata: *const core::ffi::c_void,
) -> i32 {
    if expected_size == 0 {
        return AIMAPPER_ERROR_UNSUPPORTED;
    }
    if metadata.is_null() || expected_size != metadata_size {
        return AIMAPPER_ERROR_BAD_VALUE;
    }
    AIMAPPER_ERROR_NONE
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_mapper5_validate_standard_set(
    standard_type: i64,
    metadata: *const u8,
    metadata_size: usize,
) -> i32 {
    if !is_supported_standard_type(standard_type) || !is_settable_standard_type(standard_type) {
        return AIMAPPER_ERROR_UNSUPPORTED;
    }
    if metadata_size == 0 {
        return if is_optional_standard_type(standard_type) {
            AIMAPPER_ERROR_NONE
        } else {
            AIMAPPER_ERROR_BAD_VALUE
        };
    }
    if metadata.is_null() || metadata_size < STANDARD_HEADER_SIZE {
        return AIMAPPER_ERROR_BAD_VALUE;
    }
    let mut reader = WireReader::new(slice::from_raw_parts(metadata, metadata_size));
    if !reader.check_standard_header(standard_type) {
        return AIMAPPER_ERROR_BAD_VALUE;
    }
    AIMAPPER_ERROR_NONE
}

#[no_mangle]
pub extern "C" fn yasvara_mapper5_validate_rect_order(
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
) -> i32 {
    if left < 0 || top < 0 || right < 0 || bottom < 0 || left > right || top > bottom {
        AIMAPPER_ERROR_BAD_VALUE
    } else {
        AIMAPPER_ERROR_NONE
    }
}

#[no_mangle]
pub extern "C" fn yasvara_mapper5_validate_lock_region(
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
    buf_width: i32,
    buf_height: i32,
) -> i32 {
    if buf_width < 0 || buf_height < 0 {
        return AIMAPPER_ERROR_BAD_VALUE;
    }
    if left < 0
        || top < 0
        || right < 0
        || bottom < 0
        || left > right
        || top > bottom
        || right > buf_width
        || bottom > buf_height
    {
        AIMAPPER_ERROR_BAD_VALUE
    } else {
        AIMAPPER_ERROR_NONE
    }
}

#[no_mangle]
pub extern "C" fn yasvara_mapper5_validate_crop_rect(
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
    plane_w: i64,
    plane_h: i64,
) -> i32 {
    if plane_w < 0 || plane_h < 0 {
        return AIMAPPER_ERROR_BAD_VALUE;
    }
    if left < 0
        || top < 0
        || right < 0
        || bottom < 0
        || left > right
        || top > bottom
        || (right as i64) > plane_w
        || (bottom as i64) > plane_h
    {
        AIMAPPER_ERROR_BAD_VALUE
    } else {
        AIMAPPER_ERROR_NONE
    }
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_mapper5_encode_u64(
    standard_type: i64,
    value: u64,
    dest: *mut u8,
    dest_size: usize,
) -> i32 {
    let mut writer = WireWriter::new(opt_out_slice(dest, dest_size));
    writer.write_standard_header(standard_type);
    writer.write_u64(value);
    writer.finish()
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_mapper5_decode_u64(
    expected_standard_type: i64,
    src: *const u8,
    src_size: usize,
    out_value: *mut u64,
) -> i32 {
    if src.is_null() || out_value.is_null() || src_size < STANDARD_HEADER_SIZE + 8 {
        return AIMAPPER_ERROR_BAD_VALUE;
    }
    let mut reader = WireReader::new(slice::from_raw_parts(src, src_size));
    if !reader.check_standard_header(expected_standard_type) {
        return AIMAPPER_ERROR_BAD_VALUE;
    }
    let Some(val) = reader.read_u64() else {
        return AIMAPPER_ERROR_BAD_VALUE;
    };
    *out_value = val;
    AIMAPPER_ERROR_NONE
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_mapper5_encode_i32(
    standard_type: i64,
    value: i32,
    dest: *mut u8,
    dest_size: usize,
) -> i32 {
    let mut writer = WireWriter::new(opt_out_slice(dest, dest_size));
    writer.write_standard_header(standard_type);
    writer.write_i32(value);
    writer.finish()
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_mapper5_decode_i32(
    expected_standard_type: i64,
    src: *const u8,
    src_size: usize,
    out_value: *mut i32,
) -> i32 {
    if src.is_null() || out_value.is_null() || src_size < STANDARD_HEADER_SIZE + 4 {
        return AIMAPPER_ERROR_BAD_VALUE;
    }
    let mut reader = WireReader::new(slice::from_raw_parts(src, src_size));
    if !reader.check_standard_header(expected_standard_type) {
        return AIMAPPER_ERROR_BAD_VALUE;
    }
    let Some(val) = reader.read_i32() else {
        return AIMAPPER_ERROR_BAD_VALUE;
    };
    *out_value = val;
    AIMAPPER_ERROR_NONE
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_mapper5_encode_u32(
    standard_type: i64,
    value: u32,
    dest: *mut u8,
    dest_size: usize,
) -> i32 {
    let mut writer = WireWriter::new(opt_out_slice(dest, dest_size));
    writer.write_standard_header(standard_type);
    writer.write_u32(value);
    writer.finish()
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_mapper5_decode_u32(
    expected_standard_type: i64,
    src: *const u8,
    src_size: usize,
    out_value: *mut u32,
) -> i32 {
    if src.is_null() || out_value.is_null() || src_size < STANDARD_HEADER_SIZE + 4 {
        return AIMAPPER_ERROR_BAD_VALUE;
    }
    let mut reader = WireReader::new(slice::from_raw_parts(src, src_size));
    if !reader.check_standard_header(expected_standard_type) {
        return AIMAPPER_ERROR_BAD_VALUE;
    }
    let Some(val) = reader.read_u32() else {
        return AIMAPPER_ERROR_BAD_VALUE;
    };
    *out_value = val;
    AIMAPPER_ERROR_NONE
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_mapper5_encode_crop(
    rects: *const YasvaraMapperRect,
    num_rects: usize,
    dest: *mut u8,
    dest_size: usize,
) -> i32 {
    if num_rects > 0 && rects.is_null() {
        return -AIMAPPER_ERROR_BAD_VALUE;
    }
    let mut writer = WireWriter::new(opt_out_slice(dest, dest_size));
    writer.write_standard_header(STD_META_CROP);
    writer.write_i64(num_rects as i64);
    if num_rects > 0 {
        let rect_slice = slice::from_raw_parts(rects, num_rects);
        for r in rect_slice {
            writer.write_i32(r.left);
            writer.write_i32(r.top);
            writer.write_i32(r.right);
            writer.write_i32(r.bottom);
        }
    }
    writer.finish()
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_mapper5_decode_crop(
    src: *const u8,
    src_size: usize,
    out_rects: *mut YasvaraMapperRect,
    max_rects: usize,
    out_num_rects: *mut usize,
) -> i32 {
    if src.is_null() || out_num_rects.is_null() || src_size < STANDARD_HEADER_SIZE + 8 {
        return AIMAPPER_ERROR_BAD_VALUE;
    }
    let mut reader = WireReader::new(slice::from_raw_parts(src, src_size));
    if !reader.check_standard_header(STD_META_CROP) {
        return AIMAPPER_ERROR_BAD_VALUE;
    }
    let Some(raw_count) = reader.read_i64() else {
        return AIMAPPER_ERROR_BAD_VALUE;
    };
    if raw_count < 0 {
        return AIMAPPER_ERROR_BAD_VALUE;
    }
    let Ok(count) = usize::try_from(raw_count) else {
        return AIMAPPER_ERROR_BAD_VALUE;
    };
    *out_num_rects = count;
    if count > max_rects || (count > 0 && out_rects.is_null()) {
        return AIMAPPER_ERROR_BAD_VALUE;
    }
    for i in 0..count {
        let (Some(left), Some(top), Some(right), Some(bottom)) = (
            reader.read_i32(),
            reader.read_i32(),
            reader.read_i32(),
            reader.read_i32(),
        ) else {
            return AIMAPPER_ERROR_BAD_VALUE;
        };
        *out_rects.add(i) = YasvaraMapperRect {
            left,
            top,
            right,
            bottom,
        };
    }
    AIMAPPER_ERROR_NONE
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_mapper5_encode_plane_layouts(
    planes: *const YasvaraPlaneLayout,
    num_planes: usize,
    dest: *mut u8,
    dest_size: usize,
) -> i32 {
    if num_planes > 0 && planes.is_null() {
        return -AIMAPPER_ERROR_BAD_VALUE;
    }
    let mut writer = WireWriter::new(opt_out_slice(dest, dest_size));
    writer.write_standard_header(STD_META_PLANE_LAYOUTS);
    writer.write_i64(num_planes as i64);
    if num_planes > 0 {
        let plane_slice = slice::from_raw_parts(planes, num_planes);
        for p in plane_slice {
            if p.num_components > 0 && p.components.is_null() {
                return -AIMAPPER_ERROR_BAD_VALUE;
            }
            writer.write_i64(p.num_components as i64);
            if p.num_components > 0 {
                let comp_slice = slice::from_raw_parts(p.components, p.num_components);
                for c in comp_slice {
                    if c.type_name_len > 0 && c.type_name.is_null() {
                        return -AIMAPPER_ERROR_BAD_VALUE;
                    }
                    writer.write_i64(c.type_name_len as i64);
                    if c.type_name_len > 0 {
                        writer.write_bytes(slice::from_raw_parts(c.type_name, c.type_name_len));
                    }
                    writer.write_i64(c.type_value);
                    writer.write_i64(c.offset_in_bits);
                    writer.write_i64(c.size_in_bits);
                }
            }
            writer.write_i64(p.offset_in_bytes);
            writer.write_i64(p.sample_increment_in_bits);
            writer.write_i64(p.stride_in_bytes);
            writer.write_i64(p.width_in_samples);
            writer.write_i64(p.height_in_samples);
            writer.write_i64(p.total_size_in_bytes);
            writer.write_i64(p.horizontal_subsampling);
            writer.write_i64(p.vertical_subsampling);
        }
    }
    writer.finish()
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_mapper5_validate_plane_layouts(
    src: *const u8,
    src_size: usize,
    out_num_planes: *mut usize,
) -> i32 {
    if src.is_null() || src_size < STANDARD_HEADER_SIZE + 8 {
        return AIMAPPER_ERROR_BAD_VALUE;
    }
    let mut reader = WireReader::new(slice::from_raw_parts(src, src_size));
    if !reader.check_standard_header(STD_META_PLANE_LAYOUTS) {
        return AIMAPPER_ERROR_BAD_VALUE;
    }
    let Some(raw_planes) = reader.read_i64() else {
        return AIMAPPER_ERROR_BAD_VALUE;
    };
    if raw_planes < 0 {
        return AIMAPPER_ERROR_BAD_VALUE;
    }
    let Ok(num_planes) = usize::try_from(raw_planes) else {
        return AIMAPPER_ERROR_BAD_VALUE;
    };
    for _ in 0..num_planes {
        let Some(raw_comps) = reader.read_i64() else {
            return AIMAPPER_ERROR_BAD_VALUE;
        };
        if raw_comps < 0 {
            return AIMAPPER_ERROR_BAD_VALUE;
        }
        let Ok(num_comps) = usize::try_from(raw_comps) else {
            return AIMAPPER_ERROR_BAD_VALUE;
        };
        for _ in 0..num_comps {
            if reader.read_string_bytes().is_none()
                || reader.read_i64().is_none()
                || reader.read_i64().is_none()
                || reader.read_i64().is_none()
            {
                return AIMAPPER_ERROR_BAD_VALUE;
            }
        }
        // 8 x int64_t plane layout geometry fields
        for _ in 0..8 {
            if reader.read_i64().is_none() {
                return AIMAPPER_ERROR_BAD_VALUE;
            }
        }
    }
    if !out_num_planes.is_null() {
        *out_num_planes = num_planes;
    }
    AIMAPPER_ERROR_NONE
}

// ---------------------------------------------------------------------------
// Host Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_crc32c_known_vector_and_const_parity() {
        // RFC 3720 Castagnoli CRC32C test vector for "123456789" is 0xE3069283.
        assert_eq!(crc32c_const(b"123456789"), 0xE306_9283);
        assert_eq!(crc32c_hw(0, b"123456789"), 0xE306_9283);
        assert_eq!(
            crc32c_hw(0, STANDARD_METADATA_NAME),
            CRC32C_STANDARD_NAME
        );
        assert_eq!(
            crc32c_hw(0, VENDOR_QTI_METADATA_NAME),
            CRC32C_VENDOR_QTI_NAME
        );
    }

    #[test]
    fn test_metadata_type_classification_and_dispatch_key() {
        let std_cstr = b"android.hardware.graphics.common.StandardMetadataType\0";
        let qti_cstr = b"QTI\0";
        let bad_cstr = b"vendor.other.MetadataType\0";
        let same_len_wrong = b"android.hardware.graphics.common.StandardMetadataTypX\0";

        unsafe {
            assert_eq!(
                yasvara_mapper5_classify_metadata_type(
                    std_cstr.as_ptr() as *const c_char,
                    STD_META_WIDTH
                ),
                META_DOMAIN_STANDARD
            );
            assert!(yasvara_mapper5_is_standard_metadata(
                std_cstr.as_ptr() as *const c_char
            ));
            assert!(!yasvara_mapper5_is_vendor_qti_metadata(
                std_cstr.as_ptr() as *const c_char
            ));

            assert_eq!(
                yasvara_mapper5_classify_metadata_type(qti_cstr.as_ptr() as *const c_char, 10000),
                META_DOMAIN_VENDOR_QTI
            );
            assert!(yasvara_mapper5_is_vendor_qti_metadata(
                qti_cstr.as_ptr() as *const c_char
            ));

            assert_eq!(
                yasvara_mapper5_classify_metadata_type(bad_cstr.as_ptr() as *const c_char, 1),
                META_DOMAIN_UNKNOWN
            );
            assert_eq!(
                yasvara_mapper5_classify_metadata_type(
                    same_len_wrong.as_ptr() as *const c_char,
                    1
                ),
                META_DOMAIN_UNKNOWN
            );
            assert_eq!(
                yasvara_mapper5_classify_metadata_type(ptr::null(), 1),
                META_DOMAIN_UNKNOWN
            );

            let k1 = yasvara_mapper5_dispatch_key(std_cstr.as_ptr() as *const c_char, STD_META_WIDTH);
            let k2 = yasvara_mapper5_dispatch_key(std_cstr.as_ptr() as *const c_char, STD_META_HEIGHT);
            let k3 = yasvara_mapper5_dispatch_key(qti_cstr.as_ptr() as *const c_char, STD_META_WIDTH);
            assert_ne!(k1, k2);
            assert_ne!(k1, k3);
        }
    }

    #[test]
    fn test_neon_streq_and_memcpy_and_bounded_copy() {
        let a = b"android.hardware.graphics.common.StandardMetadataType";
        let mut b = *a;
        unsafe {
            assert!(yasvara_mapper5_neon_streq(a.as_ptr(), b.as_ptr(), a.len()));
            b[52] = b'X';
            assert!(!yasvara_mapper5_neon_streq(a.as_ptr(), b.as_ptr(), a.len()));
            assert!(!yasvara_mapper5_neon_streq(ptr::null(), b.as_ptr(), 4));
            assert!(yasvara_mapper5_neon_streq(ptr::null(), ptr::null(), 0));

            let src = [0xA5u8; 137];
            let mut dst = [0u8; 137];
            assert_eq!(
                yasvara_mapper5_neon_memcpy(dst.as_mut_ptr(), src.as_ptr(), src.len()),
                137
            );
            assert_eq!(dst, src);

            // Short-buffer size query must return required size without writing.
            let mut small = [0xFFu8; 16];
            let req = yasvara_mapper5_copy_bounded(
                small.as_mut_ptr(),
                small.len(),
                src.as_ptr(),
                src.len(),
            );
            assert_eq!(req, 137);
            assert_eq!(small, [0xFFu8; 16]);

            // Null destination size query.
            assert_eq!(
                yasvara_mapper5_copy_bounded(ptr::null_mut(), 0, src.as_ptr(), src.len()),
                137
            );
        }
    }

    #[test]
    fn test_standard_metadata_u64_i32_u32_roundtrip_and_short_buffer() {
        let mut buf = [0u8; 128];
        unsafe {
            // Short buffer query for WIDTH (69 + 8 = 77 bytes).
            let req = yasvara_mapper5_encode_u64(STD_META_WIDTH, 1280, ptr::null_mut(), 0);
            assert_eq!(req, 77);

            let short_req = yasvara_mapper5_encode_u64(STD_META_WIDTH, 1280, buf.as_mut_ptr(), 32);
            assert_eq!(short_req, 77);

            // Full encode & decode for BUFFER_ID, WIDTH, HEIGHT, USAGE.
            for &(ty, val) in &[
                (STD_META_BUFFER_ID, 0xDEAD_BEEF_CAFE_BABEu64),
                (STD_META_WIDTH, 1220u64),
                (STD_META_HEIGHT, 2712u64),
                (STD_META_USAGE, 0x0000_0000_0001_0B00u64),
            ] {
                let written = yasvara_mapper5_encode_u64(ty, val, buf.as_mut_ptr(), buf.len());
                assert_eq!(written, 77);
                let mut decoded = 0u64;
                assert_eq!(
                    yasvara_mapper5_decode_u64(ty, buf.as_ptr(), written as usize, &mut decoded),
                    AIMAPPER_ERROR_NONE
                );
                assert_eq!(decoded, val);
                // Mismatched type must fail with BAD_VALUE.
                assert_eq!(
                    yasvara_mapper5_decode_u64(
                        STD_META_LAYER_COUNT,
                        buf.as_ptr(),
                        written as usize,
                        &mut decoded
                    ),
                    AIMAPPER_ERROR_BAD_VALUE
                );
            }

            // i32 roundtrip: PIXEL_FORMAT_REQUESTED, DATASPACE, BLEND_MODE (69 + 4 = 73 bytes).
            for &(ty, val) in &[
                (STD_META_PIXEL_FORMAT_REQUESTED, 1i32),
                (STD_META_DATASPACE, 0x0881_0000i32),
                (STD_META_BLEND_MODE, 2i32),
            ] {
                let written = yasvara_mapper5_encode_i32(ty, val, buf.as_mut_ptr(), buf.len());
                assert_eq!(written, 73);
                let mut decoded = 0i32;
                assert_eq!(
                    yasvara_mapper5_decode_i32(ty, buf.as_ptr(), written as usize, &mut decoded),
                    AIMAPPER_ERROR_NONE
                );
                assert_eq!(decoded, val);
            }

            // u32 roundtrip: STRIDE.
            let written = yasvara_mapper5_encode_u32(STD_META_STRIDE, 1280, buf.as_mut_ptr(), buf.len());
            assert_eq!(written, 73);
            let mut stride = 0u32;
            assert_eq!(
                yasvara_mapper5_decode_u32(STD_META_STRIDE, buf.as_ptr(), written as usize, &mut stride),
                AIMAPPER_ERROR_NONE
            );
            assert_eq!(stride, 1280);
        }
    }

    #[test]
    fn test_crop_and_plane_layouts_encode_decode() {
        let rects = [
            YasvaraMapperRect {
                left: 0,
                top: 0,
                right: 1220,
                bottom: 2712,
            },
            YasvaraMapperRect {
                left: 0,
                top: 0,
                right: 610,
                bottom: 1356,
            },
        ];
        let mut buf = [0u8; 512];
        unsafe {
            // 69 + 8 + 2 * 16 = 109 bytes.
            let req = yasvara_mapper5_encode_crop(rects.as_ptr(), rects.len(), ptr::null_mut(), 0);
            assert_eq!(req, 109);

            let written =
                yasvara_mapper5_encode_crop(rects.as_ptr(), rects.len(), buf.as_mut_ptr(), buf.len());
            assert_eq!(written, 109);

            let mut out_rects = [YasvaraMapperRect {
                left: 0,
                top: 0,
                right: 0,
                bottom: 0,
            }; 4];
            let mut out_count = 0usize;
            assert_eq!(
                yasvara_mapper5_decode_crop(
                    buf.as_ptr(),
                    written as usize,
                    out_rects.as_mut_ptr(),
                    out_rects.len(),
                    &mut out_count
                ),
                AIMAPPER_ERROR_NONE
            );
            assert_eq!(out_count, 2);
            assert_eq!(out_rects[0], rects[0]);
            assert_eq!(out_rects[1], rects[1]);

            // PlaneLayouts roundtrip & validation.
            let comp_type_name = b"android.hardware.graphics.common.PlaneLayoutComponentType";
            let comp = YasvaraPlaneLayoutComponent {
                type_name: comp_type_name.as_ptr(),
                type_name_len: comp_type_name.len(),
                type_value: 1, // Y
                offset_in_bits: 0,
                size_in_bits: 8,
            };
            let plane = YasvaraPlaneLayout {
                components: &comp,
                num_components: 1,
                offset_in_bytes: 0,
                sample_increment_in_bits: 8,
                stride_in_bytes: 1280,
                width_in_samples: 1220,
                height_in_samples: 2712,
                total_size_in_bytes: 1280 * 2712,
                horizontal_subsampling: 1,
                vertical_subsampling: 1,
            };
            let req_pl = yasvara_mapper5_encode_plane_layouts(&plane, 1, ptr::null_mut(), 0);
            let written_pl =
                yasvara_mapper5_encode_plane_layouts(&plane, 1, buf.as_mut_ptr(), buf.len());
            assert_eq!(req_pl, written_pl);
            assert!(written_pl > STANDARD_HEADER_SIZE as i32);

            let mut num_planes = 0usize;
            assert_eq!(
                yasvara_mapper5_validate_plane_layouts(
                    buf.as_ptr(),
                    written_pl as usize,
                    &mut num_planes
                ),
                AIMAPPER_ERROR_NONE
            );
            assert_eq!(num_planes, 1);

            // Truncated plane layout must fail.
            assert_eq!(
                yasvara_mapper5_validate_plane_layouts(
                    buf.as_ptr(),
                    (written_pl as usize) - 4,
                    &mut num_planes
                ),
                AIMAPPER_ERROR_BAD_VALUE
            );
        }
    }

    #[test]
    fn test_validation_guards_and_bounds() {
        let mut buf = [0u8; 128];
        unsafe {
            // Read-only standard metadata rejected on set.
            assert_eq!(
                yasvara_mapper5_validate_standard_set(STD_META_WIDTH, buf.as_ptr(), buf.len()),
                AIMAPPER_ERROR_UNSUPPORTED
            );
            // Optional HDR reset (nullptr, 0) allowed.
            assert_eq!(
                yasvara_mapper5_validate_standard_set(STD_META_SMPTE2086, ptr::null(), 0),
                AIMAPPER_ERROR_NONE
            );
            // Non-optional DATASPACE with empty payload rejected.
            assert_eq!(
                yasvara_mapper5_validate_standard_set(STD_META_DATASPACE, ptr::null(), 0),
                AIMAPPER_ERROR_BAD_VALUE
            );
            // Valid encoded DATASPACE passes pre-validation.
            let sz = yasvara_mapper5_encode_i32(STD_META_DATASPACE, 1, buf.as_mut_ptr(), buf.len());
            assert_eq!(
                yasvara_mapper5_validate_standard_set(STD_META_DATASPACE, buf.as_ptr(), sz as usize),
                AIMAPPER_ERROR_NONE
            );
            // Vendor get/set size checks.
            assert_eq!(
                yasvara_mapper5_check_vendor_get_size(0, 8, buf.as_ptr() as *const _),
                -AIMAPPER_ERROR_UNSUPPORTED
            );
            assert_eq!(
                yasvara_mapper5_check_vendor_get_size(16, 8, buf.as_ptr() as *const _),
                16
            );
            assert_eq!(
                yasvara_mapper5_check_vendor_get_size(16, 16, ptr::null()),
                16
            );
            assert_eq!(
                yasvara_mapper5_check_vendor_get_size(16, 16, buf.as_ptr() as *const _),
                0
            );
            assert_eq!(
                yasvara_mapper5_check_vendor_set_size(16, 8, buf.as_ptr() as *const _),
                AIMAPPER_ERROR_BAD_VALUE
            );
            assert_eq!(
                yasvara_mapper5_check_vendor_set_size(16, 16, buf.as_ptr() as *const _),
                AIMAPPER_ERROR_NONE
            );
        }

        // Lock & crop rect bounds validation.
        assert_eq!(yasvara_mapper5_validate_lock_region(0, 0, 100, 200, 1220, 2712), AIMAPPER_ERROR_NONE);
        assert_eq!(yasvara_mapper5_validate_lock_region(0, 0, 0, 0, 1220, 2712), AIMAPPER_ERROR_NONE);
        assert_eq!(yasvara_mapper5_validate_lock_region(-1, 0, 100, 200, 1220, 2712), AIMAPPER_ERROR_BAD_VALUE);
        assert_eq!(yasvara_mapper5_validate_lock_region(200, 0, 100, 200, 1220, 2712), AIMAPPER_ERROR_BAD_VALUE);
        assert_eq!(yasvara_mapper5_validate_lock_region(0, 0, 1221, 200, 1220, 2712), AIMAPPER_ERROR_BAD_VALUE);
        assert_eq!(yasvara_mapper5_validate_crop_rect(0, 0, 1220, 2712, 1220, 2712), AIMAPPER_ERROR_NONE);
        assert_eq!(yasvara_mapper5_validate_crop_rect(0, 0, 1220, 2713, 1220, 2712), AIMAPPER_ERROR_BAD_VALUE);
    }

    #[test]
    fn test_bounded_name_copy_and_strnlen() {
        let mut dst = [0xAAu8; 8];
        let src = b"SurfaceView[com.example]";
        unsafe {
            let n = yasvara_mapper5_copy_name_bounded(
                dst.as_mut_ptr(),
                dst.len(),
                src.as_ptr(),
                src.len(),
            );
            assert_eq!(n, 7);
            assert_eq!(&dst[..7], b"Surface");
            assert_eq!(dst[7], 0);
            assert_eq!(yasvara_mapper5_strnlen_bounded(dst.as_ptr(), dst.len()), 7);
        }
    }
}
