// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Zero-allocation `#![no_std]` Rust hotpath for SnapAlloc `SnapMetadataManager`.
//!
//! Targets ARMv9.2-A (Snapdragon 8s Gen 4 / Cortex-X4 + A720):
//! - Compile-time AArch64 NEON (`core::arch::aarch64`) for aligned/unaligned metadata block
//!   copy, zeroing, comparison, and 16-byte `Rect` transfers.
//! - Compile-time AArch64 HW CRC32C (`__crc32cb`/`h`/`w`/`d`) for metadata key dispatch
//!   and payload integrity tagging, with exact Castagnoli scalar fallback on non-AArch64 hosts.
//! - Strictly 0 SVE/SVE2, 0 runtime `getauxval`, 0 heap allocation, strict bounds checks.

#![cfg_attr(not(test), no_std)]
#![allow(clippy::missing_safety_doc)]

use core::ptr;

#[cfg(all(feature = "standalone", not(test)))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {
        core::hint::spin_loop();
    }
}

/// Status codes matching `vendor::qti::hardware::display::snapalloc::Error`.
pub const YAS_SNAP_META_OK: i32 = 0;
pub const YAS_SNAP_META_ERR_BAD_DESCRIPTOR: i32 = 1;
pub const YAS_SNAP_META_ERR_BAD_BUFFER: i32 = 2;
pub const YAS_SNAP_META_ERR_BAD_VALUE: i32 = 3;
pub const YAS_SNAP_META_ERR_NO_RESOURCES: i32 = 5;
pub const YAS_SNAP_META_ERR_UNSUPPORTED: i32 = 7;
pub const YAS_SNAP_META_ERR_METADATA_NOT_SET: i32 = 9;

/// Metadata state table constants matching `SnapMetadataManagerDefs.h` and `SnapUtils.h`.
pub const METADATA_SET_SIZE: usize = 512;
pub const QTI_VT_TIMESTAMP: i32 = 10_000;
pub const CUSTOM_CONTENT_METADATA_TYPE: i32 = 10_029;
pub const SMPTE2094_10_TYPE: i32 = 10_050;
pub const SLOT_COUNT: usize = 65;
pub const MAX_BLOCK_BYTES: usize = 64 * 1024;

// ---------------------------------------------------------------------------
// O(1) Metadata Type Dispatch & Traits Tables (140 bytes total)
// ---------------------------------------------------------------------------

/// Standard metadata type (`0..24`) -> dense slot index (`0..18`) or `-1`.
const STD_SLOT_LUT: [i8; 24] = [
    -1, // 0: METADATA_TYPE_INVALID
    0,  // 1: BUFFER_ID
    1,  // 2: NAME
    2,  // 3: WIDTH
    3,  // 4: HEIGHT
    4,  // 5: LAYER_COUNT
    5,  // 6: PIXEL_FORMAT_REQUESTED
    6,  // 7: PIXEL_FORMAT_FOURCC
    7,  // 8: DRM_PIXEL_FORMAT_MODIFIER
    8,  // 9: USAGE
    9,  // 10: ALLOCATION_SIZE
    10, // 11: PROTECTED_CONTENT
    11, // 12: COMPRESSION
    12, // 13: INTERLACED
    13, // 14: CHROMA_SITING
    14, // 15: PLANE_LAYOUTS
    15, // 16: CROP
    16, // 17: DATASPACE
    17, // 18: BLEND_MODE
    -1, // 19: unused
    -1, // 20: unused
    -1, // 21: unused
    -1, // 22: unused
    18, // 23: STRIDE
];

/// Vendor metadata type (`10000..=10050`, offset by `10000`) -> dense slot (`19..64`) or `-1`.
const VENDOR_SLOT_LUT: [i8; 51] = [
    19, // 10000: VT_TIMESTAMP
    -1, // 10001: unused
    20, // 10002: PP_PARAM_INTERLACED
    21, // 10003: VIDEO_PERF_MODE
    22, // 10004: GRAPHICS_METADATA
    23, // 10005: UBWC_CR_STATS_INFO
    24, // 10006: REFRESH_RATE
    25, // 10007: MAP_SECURE_BUFFER
    26, // 10008: LINEAR_FORMAT
    27, // 10009: SINGLE_BUFFER_MODE
    28, // 10010: CVP_METADATA
    29, // 10011: VIDEO_HISTOGRAM_STATS
    30, // 10012: FD
    -1, // 10013: unused
    31, // 10014: ALIGNED_WIDTH_IN_PIXELS
    32, // 10015: ALIGNED_HEIGHT_IN_PIXELS
    33, // 10016: STANDARD_METADATA_STATUS
    34, // 10017: VENDOR_METADATA_STATUS
    35, // 10018: BUFFER_TYPE
    36, // 10019: VIDEO_TS_INFO
    -1, // 10020: unused
    37, // 10021: CUSTOM_DIMENSIONS_STRIDE
    38, // 10022: CUSTOM_DIMENSIONS_HEIGHT
    39, // 10023: RGB_DATA_ADDRESS
    -1, // 10024: unused
    -1, // 10025: unused
    40, // 10026: BUFFER_PERMISSION
    41, // 10027: MEM_HANDLE
    42, // 10028: TIMED_RENDERING
    43, // 10029: CUSTOM_CONTENT_METADATA
    44, // 10030: VIDEO_TRANSCODE_STATS
    45, // 10031: EARLYNOTIFY_LINECOUNT
    46, // 10032: RESERVED_REGION
    47, // 10033: FORMAT_MODIFIER
    48, // 10034: MASTERING_DISPLAY
    49, // 10035: CONTENT_LIGHT_LEVEL
    50, // 10036: DYNAMIC_METADATA
    51, // 10037: MATRIX_COEFFICIENTS
    52, // 10038: COLOR_REMAPPING_INFO
    53, // 10039: BASE_ADDRESS
    54, // 10040: IS_UBWC
    55, // 10041: IS_TILE_RENDERED
    56, // 10042: IS_CACHED
    57, // 10043: HEAP_NAME
    58, // 10044: PIXEL_FORMAT_ALLOCATED
    59, // 10045: BUFFER_DEQUEUE_DURATION
    60, // 10046: ANAMORPHIC_COMPRESSION_METADATA
    61, // 10047: BASE_VIEW
    62, // 10048: MULTI_VIEW_INFO
    63, // 10049: THREE_DIMENSIONAL_REF_INFO
    64, // 10050: SMPTE2094_10
];

/// `is_settable` trait indexed by dense slot (`0..65`), matching `metadatatype_traits_map`.
const SLOT_SETTABLE_LUT: [u8; SLOT_COUNT] = [
    0, // 0: BUFFER_ID
    0, // 1: NAME
    0, // 2: WIDTH
    0, // 3: HEIGHT
    0, // 4: LAYER_COUNT
    0, // 5: PIXEL_FORMAT_REQUESTED
    0, // 6: PIXEL_FORMAT_FOURCC
    0, // 7: DRM_PIXEL_FORMAT_MODIFIER
    0, // 8: USAGE
    0, // 9: ALLOCATION_SIZE
    0, // 10: PROTECTED_CONTENT
    0, // 11: COMPRESSION
    0, // 12: INTERLACED
    0, // 13: CHROMA_SITING
    0, // 14: PLANE_LAYOUTS
    1, // 15: CROP
    1, // 16: DATASPACE
    1, // 17: BLEND_MODE
    0, // 18: STRIDE
    1, // 19: VT_TIMESTAMP
    1, // 20: PP_PARAM_INTERLACED
    1, // 21: VIDEO_PERF_MODE
    1, // 22: GRAPHICS_METADATA
    1, // 23: UBWC_CR_STATS_INFO
    1, // 24: REFRESH_RATE
    1, // 25: MAP_SECURE_BUFFER
    1, // 26: LINEAR_FORMAT
    1, // 27: SINGLE_BUFFER_MODE
    1, // 28: CVP_METADATA
    1, // 29: VIDEO_HISTOGRAM_STATS
    0, // 30: FD
    0, // 31: ALIGNED_WIDTH_IN_PIXELS
    0, // 32: ALIGNED_HEIGHT_IN_PIXELS
    1, // 33: STANDARD_METADATA_STATUS
    1, // 34: VENDOR_METADATA_STATUS
    0, // 35: BUFFER_TYPE
    1, // 36: VIDEO_TS_INFO
    0, // 37: CUSTOM_DIMENSIONS_STRIDE
    0, // 38: CUSTOM_DIMENSIONS_HEIGHT
    0, // 39: RGB_DATA_ADDRESS
    1, // 40: BUFFER_PERMISSION
    0, // 41: MEM_HANDLE
    1, // 42: TIMED_RENDERING
    1, // 43: CUSTOM_CONTENT_METADATA
    1, // 44: VIDEO_TRANSCODE_STATS
    1, // 45: EARLYNOTIFY_LINECOUNT
    0, // 46: RESERVED_REGION
    0, // 47: FORMAT_MODIFIER
    1, // 48: MASTERING_DISPLAY
    1, // 49: CONTENT_LIGHT_LEVEL
    1, // 50: DYNAMIC_METADATA
    1, // 51: MATRIX_COEFFICIENTS
    1, // 52: COLOR_REMAPPING_INFO
    0, // 53: BASE_ADDRESS
    0, // 54: IS_UBWC
    0, // 55: IS_TILE_RENDERED
    0, // 56: IS_CACHED
    0, // 57: HEAP_NAME
    0, // 58: PIXEL_FORMAT_ALLOCATED
    1, // 59: BUFFER_DEQUEUE_DURATION
    1, // 60: ANAMORPHIC_COMPRESSION_METADATA
    0, // 61: BASE_VIEW
    0, // 62: MULTI_VIEW_INFO
    1, // 63: THREE_DIMENSIONAL_REF_INFO
    1, // 64: SMPTE2094_10
];

#[inline(always)]
pub fn dispatch_slot(metadata_type: i32) -> i32 {
    if metadata_type >= 0 && (metadata_type as usize) < STD_SLOT_LUT.len() {
        return STD_SLOT_LUT[metadata_type as usize] as i32;
    }
    if metadata_type >= QTI_VT_TIMESTAMP {
        let vendor_idx = (metadata_type - QTI_VT_TIMESTAMP) as usize;
        if vendor_idx < VENDOR_SLOT_LUT.len() {
            return VENDOR_SLOT_LUT[vendor_idx] as i32;
        }
    }
    -1
}

#[inline(always)]
pub fn is_settable_type(metadata_type: i32) -> Option<bool> {
    let slot = dispatch_slot(metadata_type);
    if slot < 0 {
        None
    } else {
        Some(SLOT_SETTABLE_LUT[slot as usize] != 0)
    }
}

// ---------------------------------------------------------------------------
// Hardware CRC32C (Castagnoli 0x82F63B78) — AArch64 `__crc32c*` + scalar fallback
// ---------------------------------------------------------------------------

#[cfg(any(not(all(target_arch = "aarch64", target_feature = "crc")), test))]
const CRC32C_POLY: u32 = 0x82F6_3B78;

#[cfg(any(not(all(target_arch = "aarch64", target_feature = "crc")), test))]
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

#[cfg(any(not(all(target_arch = "aarch64", target_feature = "crc")), test))]
const CRC32C_TABLE: [u32; 256] = make_crc32c_table();

/// Scalar Castagnoli CRC32C (RFC 3720 / iSCSI standard init/finalize convention).
#[cfg(any(not(all(target_arch = "aarch64", target_feature = "crc")), test))]
#[inline]
pub fn crc32c_scalar(data: &[u8], seed: u32) -> u32 {
    let mut crc = !seed;
    for &b in data {
        crc = CRC32C_TABLE[((crc ^ b as u32) & 0xFF) as usize] ^ (crc >> 8);
    }
    !crc
}

/// Hardware-accelerated Castagnoli CRC32C on AArch64 (`+crc`), scalar fallback on host.
#[inline]
pub fn crc32c(data: &[u8], seed: u32) -> u32 {
    #[cfg(all(target_arch = "aarch64", target_feature = "crc"))]
    {
        // SAFETY: `target_feature = "crc"` is statically guaranteed at compile time.
        unsafe { crc32c_aarch64(data, seed) }
    }
    #[cfg(not(all(target_arch = "aarch64", target_feature = "crc")))]
    {
        crc32c_scalar(data, seed)
    }
}

#[cfg(all(target_arch = "aarch64", target_feature = "crc"))]
#[inline]
unsafe fn crc32c_aarch64(data: &[u8], seed: u32) -> u32 {
    use core::arch::aarch64::{__crc32cb, __crc32cd, __crc32ch, __crc32cw};

    let mut crc = !seed;
    let mut ptr = data.as_ptr();
    let mut rem = data.len();

    while rem >= 8 {
        let word = ptr::read_unaligned(ptr.cast::<u64>());
        crc = __crc32cd(crc, word);
        ptr = ptr.add(8);
        rem -= 8;
    }
    if rem >= 4 {
        let word = ptr::read_unaligned(ptr.cast::<u32>());
        crc = __crc32cw(crc, word);
        ptr = ptr.add(4);
        rem -= 4;
    }
    if rem >= 2 {
        let half = ptr::read_unaligned(ptr.cast::<u16>());
        crc = __crc32ch(crc, half);
        ptr = ptr.add(2);
        rem -= 2;
    }
    if rem == 1 {
        crc = __crc32cb(crc, *ptr);
    }
    !crc
}

/// Fast single-word hardware CRC32C hash of a `metadata_type` key.
#[inline]
pub fn crc32c_type_key(metadata_type: i32) -> u32 {
    #[cfg(all(target_arch = "aarch64", target_feature = "crc"))]
    {
        // SAFETY: `target_feature = "crc"` is statically guaranteed at compile time.
        unsafe { !core::arch::aarch64::__crc32cw(!0u32, metadata_type as u32) }
    }
    #[cfg(not(all(target_arch = "aarch64", target_feature = "crc")))]
    {
        crc32c_scalar(&(metadata_type as u32).to_le_bytes(), 0)
    }
}

// ---------------------------------------------------------------------------
// ARM64 NEON Metadata Block Copy / Zero / Compare Primitives
// ---------------------------------------------------------------------------

#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
#[inline]
unsafe fn neon_copy_nonoverlapping(dst: *mut u8, src: *const u8, len: usize) {
    use core::arch::aarch64::{vld1q_u8, vst1q_u8};

    let mut offset = 0usize;
    while offset + 64 <= len {
        let v0 = vld1q_u8(src.add(offset));
        let v1 = vld1q_u8(src.add(offset + 16));
        let v2 = vld1q_u8(src.add(offset + 32));
        let v3 = vld1q_u8(src.add(offset + 48));
        vst1q_u8(dst.add(offset), v0);
        vst1q_u8(dst.add(offset + 16), v1);
        vst1q_u8(dst.add(offset + 32), v2);
        vst1q_u8(dst.add(offset + 48), v3);
        offset += 64;
    }
    while offset + 16 <= len {
        let v = vld1q_u8(src.add(offset));
        vst1q_u8(dst.add(offset), v);
        offset += 16;
    }
    if offset < len {
        ptr::copy_nonoverlapping(src.add(offset), dst.add(offset), len - offset);
    }
}

#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
#[inline]
unsafe fn neon_zero_bytes(dst: *mut u8, len: usize) {
    use core::arch::aarch64::{vdupq_n_u8, vst1q_u8};

    let zero = vdupq_n_u8(0);
    let mut offset = 0usize;
    while offset + 64 <= len {
        vst1q_u8(dst.add(offset), zero);
        vst1q_u8(dst.add(offset + 16), zero);
        vst1q_u8(dst.add(offset + 32), zero);
        vst1q_u8(dst.add(offset + 48), zero);
        offset += 64;
    }
    while offset + 16 <= len {
        vst1q_u8(dst.add(offset), zero);
        offset += 16;
    }
    if offset < len {
        ptr::write_bytes(dst.add(offset), 0, len - offset);
    }
}

#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
#[inline]
unsafe fn neon_compare_bytes(a: *const u8, b: *const u8, len: usize) -> bool {
    use core::arch::aarch64::{veorq_u8, vld1q_u8, vmaxvq_u32, vorrq_u8, vreinterpretq_u32_u8};

    let mut offset = 0usize;
    while offset + 64 <= len {
        let d0 = veorq_u8(vld1q_u8(a.add(offset)), vld1q_u8(b.add(offset)));
        let d1 = veorq_u8(vld1q_u8(a.add(offset + 16)), vld1q_u8(b.add(offset + 16)));
        let d2 = veorq_u8(vld1q_u8(a.add(offset + 32)), vld1q_u8(b.add(offset + 32)));
        let d3 = veorq_u8(vld1q_u8(a.add(offset + 48)), vld1q_u8(b.add(offset + 48)));
        let acc = vorrq_u8(vorrq_u8(d0, d1), vorrq_u8(d2, d3));
        if vmaxvq_u32(vreinterpretq_u32_u8(acc)) != 0 {
            return false;
        }
        offset += 64;
    }
    while offset + 16 <= len {
        let d = veorq_u8(vld1q_u8(a.add(offset)), vld1q_u8(b.add(offset)));
        if vmaxvq_u32(vreinterpretq_u32_u8(d)) != 0 {
            return false;
        }
        offset += 16;
    }
    while offset < len {
        if *a.add(offset) != *b.add(offset) {
            return false;
        }
        offset += 1;
    }
    true
}

#[inline]
fn ranges_overlap(a: usize, b: usize, len: usize) -> bool {
    let diff = a.abs_diff(b);
    diff < len
}

/// Safe metadata block copy with strict bounds and overlap handling.
#[inline]
pub unsafe fn copy_block(dst: *mut u8, src: *const u8, len: usize) -> i32 {
    if len == 0 {
        return YAS_SNAP_META_OK;
    }
    if dst.is_null() || src.is_null() || len > MAX_BLOCK_BYTES {
        return YAS_SNAP_META_ERR_BAD_VALUE;
    }
    if dst as usize == src as usize {
        return YAS_SNAP_META_OK;
    }
    if ranges_overlap(dst as usize, src as usize, len) {
        ptr::copy(src, dst, len);
        return YAS_SNAP_META_OK;
    }

    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    {
        neon_copy_nonoverlapping(dst, src, len);
    }
    #[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
    {
        ptr::copy_nonoverlapping(src, dst, len);
    }
    YAS_SNAP_META_OK
}

/// Safe metadata block zeroing with strict bounds checks.
#[inline]
pub unsafe fn zero_block(dst: *mut u8, len: usize) -> i32 {
    if len == 0 {
        return YAS_SNAP_META_OK;
    }
    if dst.is_null() || len > MAX_BLOCK_BYTES {
        return YAS_SNAP_META_ERR_BAD_VALUE;
    }

    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    {
        neon_zero_bytes(dst, len);
    }
    #[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
    {
        ptr::write_bytes(dst, 0, len);
    }
    YAS_SNAP_META_OK
}

/// Safe metadata block comparison (`1` equal, `0` unequal, `-1` invalid args).
#[inline]
pub unsafe fn compare_block(a: *const u8, b: *const u8, len: usize) -> i32 {
    if len == 0 {
        return 1;
    }
    if a.is_null() || b.is_null() || len > MAX_BLOCK_BYTES {
        return -1;
    }
    if a as usize == b as usize {
        return 1;
    }

    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    {
        if neon_compare_bytes(a, b, len) {
            1
        } else {
            0
        }
    }
    #[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
    {
        let sa = core::slice::from_raw_parts(a, len);
        let sb = core::slice::from_raw_parts(b, len);
        if sa == sb {
            1
        } else {
            0
        }
    }
}

// ---------------------------------------------------------------------------
// extern "C" FFI Exports
// ---------------------------------------------------------------------------

#[no_mangle]
pub extern "C" fn yasvara_snap_meta_dispatch_slot(metadata_type: i32) -> i32 {
    dispatch_slot(metadata_type)
}

#[no_mangle]
pub extern "C" fn yasvara_snap_meta_is_supported(metadata_type: i32) -> i32 {
    if dispatch_slot(metadata_type) >= 0 {
        1
    } else {
        0
    }
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_snap_meta_is_settable(
    metadata_type: i32,
    out_is_settable: *mut u8,
) -> i32 {
    if out_is_settable.is_null() {
        return YAS_SNAP_META_ERR_BAD_VALUE;
    }
    *out_is_settable = 0;
    match is_settable_type(metadata_type) {
        Some(v) => {
            *out_is_settable = if v { 1 } else { 0 };
            YAS_SNAP_META_OK
        }
        None => YAS_SNAP_META_ERR_BAD_VALUE,
    }
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_snap_meta_set_state(
    std_flags: *mut u8,
    std_len: usize,
    vendor_flags: *mut u8,
    vendor_len: usize,
    metadata_type: i32,
    state: u8,
) -> i32 {
    let val = if state != 0 { 1u8 } else { 0u8 };
    if metadata_type >= QTI_VT_TIMESTAMP {
        if vendor_flags.is_null() {
            return YAS_SNAP_META_ERR_BAD_VALUE;
        }
        let idx = (metadata_type - QTI_VT_TIMESTAMP) as usize;
        let limit = vendor_len.min(METADATA_SET_SIZE);
        if idx < limit {
            *vendor_flags.add(idx) = val;
            if metadata_type == SMPTE2094_10_TYPE {
                let custom_idx = (CUSTOM_CONTENT_METADATA_TYPE - QTI_VT_TIMESTAMP) as usize;
                if custom_idx < limit {
                    *vendor_flags.add(custom_idx) = val;
                }
            }
            return YAS_SNAP_META_OK;
        }
        return YAS_SNAP_META_ERR_BAD_VALUE;
    }

    if metadata_type < 0 || std_flags.is_null() {
        return YAS_SNAP_META_ERR_BAD_VALUE;
    }
    let idx = metadata_type as usize;
    let limit = std_len.min(METADATA_SET_SIZE);
    if idx < limit {
        *std_flags.add(idx) = val;
        YAS_SNAP_META_OK
    } else {
        YAS_SNAP_META_ERR_BAD_VALUE
    }
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_snap_meta_get_state_raw(
    std_flags: *const u8,
    std_len: usize,
    vendor_flags: *const u8,
    vendor_len: usize,
    metadata_type: i32,
) -> u8 {
    if metadata_type >= QTI_VT_TIMESTAMP {
        if vendor_flags.is_null() {
            return 0;
        }
        let idx = (metadata_type - QTI_VT_TIMESTAMP) as usize;
        let limit = vendor_len.min(METADATA_SET_SIZE);
        if idx < limit {
            return if *vendor_flags.add(idx) != 0 { 1 } else { 0 };
        }
        return 0;
    }

    if metadata_type < 0 || std_flags.is_null() {
        return 0;
    }
    let idx = metadata_type as usize;
    let limit = std_len.min(METADATA_SET_SIZE);
    if idx < limit {
        if *std_flags.add(idx) != 0 { 1 } else { 0 }
    } else {
        0
    }
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_snap_meta_get_state(
    std_flags: *const u8,
    std_len: usize,
    vendor_flags: *const u8,
    vendor_len: usize,
    metadata_type: i32,
    out_state: *mut u8,
) -> i32 {
    if out_state.is_null() {
        return YAS_SNAP_META_ERR_UNSUPPORTED;
    }
    if std_flags.is_null() || vendor_flags.is_null() {
        *out_state = 0;
        return YAS_SNAP_META_ERR_BAD_VALUE;
    }

    let is_settable = match is_settable_type(metadata_type) {
        Some(v) => v,
        None => {
            *out_state = 0;
            return YAS_SNAP_META_ERR_BAD_VALUE;
        }
    };

    if is_settable
        && yasvara_snap_meta_get_state_raw(
            std_flags,
            std_len,
            vendor_flags,
            vendor_len,
            metadata_type,
        ) == 0
    {
        *out_state = 0;
        return YAS_SNAP_META_OK;
    }

    *out_state = 1;
    YAS_SNAP_META_OK
}

#[no_mangle]
pub extern "C" fn yasvara_snap_meta_type_crc32c(metadata_type: i32) -> u32 {
    crc32c_type_key(metadata_type)
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_snap_meta_payload_crc32c(
    data: *const u8,
    len: usize,
    seed: u32,
) -> u32 {
    if data.is_null() || len == 0 || len > MAX_BLOCK_BYTES {
        return seed;
    }
    let slice = core::slice::from_raw_parts(data, len);
    crc32c(slice, seed)
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_snap_meta_tag_key_payload(
    metadata_type: i32,
    payload: *const u8,
    len: usize,
) -> u32 {
    let key_crc = crc32c_type_key(metadata_type);
    if payload.is_null() || len == 0 || len > MAX_BLOCK_BYTES {
        return key_crc;
    }
    let slice = core::slice::from_raw_parts(payload, len);
    crc32c(slice, key_crc)
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_snap_meta_copy_block(
    dst: *mut u8,
    src: *const u8,
    len: usize,
) -> i32 {
    copy_block(dst, src, len)
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_snap_meta_zero_block(dst: *mut u8, len: usize) -> i32 {
    zero_block(dst, len)
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_snap_meta_compare_block(
    a: *const u8,
    b: *const u8,
    len: usize,
) -> i32 {
    compare_block(a, b, len)
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_snap_meta_copy_rect16(
    dst_ltrb: *mut i32,
    src_ltrb: *const i32,
) -> i32 {
    if dst_ltrb.is_null() || src_ltrb.is_null() {
        return YAS_SNAP_META_ERR_BAD_VALUE;
    }
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    {
        use core::arch::aarch64::{vld1q_s32, vst1q_s32};
        let v = vld1q_s32(src_ltrb);
        vst1q_s32(dst_ltrb, v);
    }
    #[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
    {
        ptr::copy(src_ltrb, dst_ltrb, 4);
    }
    YAS_SNAP_META_OK
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_snap_meta_copy_dataspace(
    dst3: *mut i32,
    src3: *const i32,
) -> i32 {
    if dst3.is_null() || src3.is_null() {
        return YAS_SNAP_META_ERR_BAD_VALUE;
    }
    ptr::copy(src3, dst3, 3);
    YAS_SNAP_META_OK
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_snap_meta_copy_cstr(
    dst: *mut core::ffi::c_char,
    dst_cap: usize,
    src: *const core::ffi::c_char,
    src_len: usize,
) -> i32 {
    if dst.is_null() || dst_cap == 0 {
        return YAS_SNAP_META_ERR_BAD_VALUE;
    }
    let max_copy = dst_cap - 1;
    let copy_len = if src.is_null() { 0 } else { src_len.min(max_copy) };
    if copy_len > 0 {
        let rc = copy_block(dst.cast::<u8>(), src.cast::<u8>(), copy_len);
        if rc != YAS_SNAP_META_OK {
            return rc;
        }
    }
    *dst.add(copy_len) = 0;
    YAS_SNAP_META_OK
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_snap_meta_calc_total_size(
    struct_size: u64,
    reserved_region_size: u64,
    custom_content_md_region_size: u64,
    page_size: u64,
    out_size: *mut u64,
) -> i32 {
    if out_size.is_null() || page_size == 0 || !page_size.is_power_of_two() {
        return YAS_SNAP_META_ERR_BAD_VALUE;
    }
    let Some(s1) = struct_size.checked_add(reserved_region_size) else {
        return YAS_SNAP_META_ERR_BAD_VALUE;
    };
    let Some(total) = s1.checked_add(custom_content_md_region_size) else {
        return YAS_SNAP_META_ERR_BAD_VALUE;
    };
    let mask = page_size - 1;
    let Some(rounded) = total.checked_add(mask).map(|v| v & !mask) else {
        return YAS_SNAP_META_ERR_BAD_VALUE;
    };
    *out_size = rounded;
    YAS_SNAP_META_OK
}

#[no_mangle]
pub extern "C" fn yasvara_snap_meta_validate_custom_region(
    region_base: u64,
    reserved_size: u64,
    expected_size: usize,
) -> i32 {
    if region_base == 0 || expected_size == 0 || reserved_size != expected_size as u64 {
        YAS_SNAP_META_ERR_UNSUPPORTED
    } else {
        YAS_SNAP_META_OK
    }
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_snap_meta_validate_crop(ltrb: *const i32) -> i32 {
    if ltrb.is_null() {
        return YAS_SNAP_META_ERR_BAD_VALUE;
    }
    let left = *ltrb;
    let top = *ltrb.add(1);
    let right = *ltrb.add(2);
    let bottom = *ltrb.add(3);
    if left < 0 || top < 0 || right < left || bottom < top {
        YAS_SNAP_META_ERR_BAD_VALUE
    } else {
        YAS_SNAP_META_OK
    }
}

#[no_mangle]
pub extern "C" fn yasvara_snap_meta_validate_dynamic_hdr(
    valid: u8,
    len: u32,
    max_len: u32,
) -> i32 {
    if valid != 0 && len > max_len {
        YAS_SNAP_META_ERR_BAD_VALUE
    } else {
        YAS_SNAP_META_OK
    }
}

#[no_mangle]
pub extern "C" fn yasvara_snap_meta_validate_cvp(size: u32, max_size: u32) -> i32 {
    if size > max_size {
        YAS_SNAP_META_ERR_BAD_VALUE
    } else {
        YAS_SNAP_META_OK
    }
}

// ---------------------------------------------------------------------------
// Host Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    const ALL_SUPPORTED: &[(i32, i32, bool)] = &[
        (1, 0, false),
        (2, 1, false),
        (3, 2, false),
        (4, 3, false),
        (5, 4, false),
        (6, 5, false),
        (7, 6, false),
        (8, 7, false),
        (9, 8, false),
        (10, 9, false),
        (11, 10, false),
        (12, 11, false),
        (13, 12, false),
        (14, 13, false),
        (15, 14, false),
        (16, 15, true),
        (17, 16, true),
        (18, 17, true),
        (23, 18, false),
        (10000, 19, true),
        (10002, 20, true),
        (10003, 21, true),
        (10004, 22, true),
        (10005, 23, true),
        (10006, 24, true),
        (10007, 25, true),
        (10008, 26, true),
        (10009, 27, true),
        (10010, 28, true),
        (10011, 29, true),
        (10012, 30, false),
        (10014, 31, false),
        (10015, 32, false),
        (10016, 33, true),
        (10017, 34, true),
        (10018, 35, false),
        (10019, 36, true),
        (10021, 37, false),
        (10022, 38, false),
        (10023, 39, false),
        (10026, 40, true),
        (10027, 41, false),
        (10028, 42, true),
        (10029, 43, true),
        (10030, 44, true),
        (10031, 45, true),
        (10032, 46, false),
        (10033, 47, false),
        (10034, 48, true),
        (10035, 49, true),
        (10036, 50, true),
        (10037, 51, true),
        (10038, 52, true),
        (10039, 53, false),
        (10040, 54, false),
        (10041, 55, false),
        (10042, 56, false),
        (10043, 57, false),
        (10044, 58, false),
        (10045, 59, true),
        (10046, 60, true),
        (10047, 61, false),
        (10048, 62, false),
        (10049, 63, true),
        (10050, 64, true),
    ];

    #[test]
    fn test_all_65_metadata_types_dispatch_and_traits() {
        assert_eq!(ALL_SUPPORTED.len(), SLOT_COUNT);
        for &(mtype, expected_slot, expected_settable) in ALL_SUPPORTED {
            assert_eq!(yasvara_snap_meta_dispatch_slot(mtype), expected_slot);
            assert_eq!(yasvara_snap_meta_is_supported(mtype), 1);
            let mut settable = 0xFFu8;
            let rc = unsafe { yasvara_snap_meta_is_settable(mtype, &mut settable) };
            assert_eq!(rc, YAS_SNAP_META_OK);
            assert_eq!(settable, if expected_settable { 1 } else { 0 });
        }
    }

    #[test]
    fn test_unsupported_and_negative_metadata_types() {
        let invalid_types = [-1, i32::MIN, 0, 19, 20, 21, 22, 24, 9999, 10001, 10013, 10020, 10024, 10025, 10051, 99999, i32::MAX];
        for &mtype in &invalid_types {
            assert_eq!(yasvara_snap_meta_dispatch_slot(mtype), -1);
            assert_eq!(yasvara_snap_meta_is_supported(mtype), 0);
            let mut settable = 1u8;
            let rc = unsafe { yasvara_snap_meta_is_settable(mtype, &mut settable) };
            assert_eq!(rc, YAS_SNAP_META_ERR_BAD_VALUE);
            assert_eq!(settable, 0);
        }
        assert_eq!(
            unsafe { yasvara_snap_meta_is_settable(16, ptr::null_mut()) },
            YAS_SNAP_META_ERR_BAD_VALUE
        );
    }

    #[test]
    fn test_metadata_state_lifecycle_and_smpte2094_mirror() {
        let mut std_flags = [0u8; METADATA_SET_SIZE];
        let mut vendor_flags = [0u8; METADATA_SET_SIZE];

        // Non-settable type (BUFFER_ID = 1) reports state=true even when flag=0.
        let mut out = 0u8;
        let rc = unsafe {
            yasvara_snap_meta_get_state(
                std_flags.as_ptr(),
                std_flags.len(),
                vendor_flags.as_ptr(),
                vendor_flags.len(),
                1,
                &mut out,
            )
        };
        assert_eq!(rc, YAS_SNAP_META_OK);
        assert_eq!(out, 1);

        // Settable type (DATASPACE = 17) reports state=false until set.
        let rc = unsafe {
            yasvara_snap_meta_get_state(
                std_flags.as_ptr(),
                std_flags.len(),
                vendor_flags.as_ptr(),
                vendor_flags.len(),
                17,
                &mut out,
            )
        };
        assert_eq!(rc, YAS_SNAP_META_OK);
        assert_eq!(out, 0);

        // Set DATASPACE = 17
        assert_eq!(
            unsafe {
                yasvara_snap_meta_set_state(
                    std_flags.as_mut_ptr(),
                    std_flags.len(),
                    vendor_flags.as_mut_ptr(),
                    vendor_flags.len(),
                    17,
                    1,
                )
            },
            YAS_SNAP_META_OK
        );
        assert_eq!(std_flags[17], 1);
        let rc = unsafe {
            yasvara_snap_meta_get_state(
                std_flags.as_ptr(),
                std_flags.len(),
                vendor_flags.as_ptr(),
                vendor_flags.len(),
                17,
                &mut out,
            )
        };
        assert_eq!(rc, YAS_SNAP_META_OK);
        assert_eq!(out, 1);

        // SMPTE2094_10 (10050) must mirror into CUSTOM_CONTENT_METADATA (10029).
        assert_eq!(
            unsafe {
                yasvara_snap_meta_set_state(
                    std_flags.as_mut_ptr(),
                    std_flags.len(),
                    vendor_flags.as_mut_ptr(),
                    vendor_flags.len(),
                    SMPTE2094_10_TYPE,
                    1,
                )
            },
            YAS_SNAP_META_OK
        );
        assert_eq!(vendor_flags[(SMPTE2094_10_TYPE - QTI_VT_TIMESTAMP) as usize], 1);
        assert_eq!(
            vendor_flags[(CUSTOM_CONTENT_METADATA_TYPE - QTI_VT_TIMESTAMP) as usize],
            1
        );

        // Reset SMPTE2094_10 clears both.
        assert_eq!(
            unsafe {
                yasvara_snap_meta_set_state(
                    std_flags.as_mut_ptr(),
                    std_flags.len(),
                    vendor_flags.as_mut_ptr(),
                    vendor_flags.len(),
                    SMPTE2094_10_TYPE,
                    0,
                )
            },
            YAS_SNAP_META_OK
        );
        assert_eq!(vendor_flags[(SMPTE2094_10_TYPE - QTI_VT_TIMESTAMP) as usize], 0);
        assert_eq!(
            vendor_flags[(CUSTOM_CONTENT_METADATA_TYPE - QTI_VT_TIMESTAMP) as usize],
            0
        );
    }

    #[test]
    fn test_metadata_state_bounds_and_null_safety() {
        let mut std_flags = [0u8; 8];
        let mut vendor_flags = [0u8; 8];
        let mut out = 1u8;

        // Out-of-bounds standard/vendor indices rejected cleanly.
        assert_eq!(
            unsafe {
                yasvara_snap_meta_set_state(
                    std_flags.as_mut_ptr(),
                    std_flags.len(),
                    vendor_flags.as_mut_ptr(),
                    vendor_flags.len(),
                    -5,
                    1,
                )
            },
            YAS_SNAP_META_ERR_BAD_VALUE
        );
        assert_eq!(
            unsafe {
                yasvara_snap_meta_set_state(
                    std_flags.as_mut_ptr(),
                    std_flags.len(),
                    vendor_flags.as_mut_ptr(),
                    vendor_flags.len(),
                    17,
                    1,
                )
            },
            YAS_SNAP_META_ERR_BAD_VALUE
        );
        assert_eq!(
            unsafe {
                yasvara_snap_meta_set_state(
                    std_flags.as_mut_ptr(),
                    std_flags.len(),
                    vendor_flags.as_mut_ptr(),
                    vendor_flags.len(),
                    10_512,
                    1,
                )
            },
            YAS_SNAP_META_ERR_BAD_VALUE
        );

        // Null out_state -> UNSUPPORTED; null flag arrays -> BAD_VALUE.
        assert_eq!(
            unsafe {
                yasvara_snap_meta_get_state(
                    std_flags.as_ptr(),
                    std_flags.len(),
                    vendor_flags.as_ptr(),
                    vendor_flags.len(),
                    16,
                    ptr::null_mut(),
                )
            },
            YAS_SNAP_META_ERR_UNSUPPORTED
        );
        assert_eq!(
            unsafe {
                yasvara_snap_meta_get_state(
                    ptr::null(),
                    METADATA_SET_SIZE,
                    vendor_flags.as_ptr(),
                    vendor_flags.len(),
                    16,
                    &mut out,
                )
            },
            YAS_SNAP_META_ERR_BAD_VALUE
        );
        assert_eq!(out, 0);
    }

    #[test]
    fn test_crc32c_known_vector_and_key_tagging() {
        // RFC 3720 Castagnoli CRC32C check value for "123456789" is 0xE3069283.
        let check = b"123456789";
        let got = unsafe { yasvara_snap_meta_payload_crc32c(check.as_ptr(), check.len(), 0) };
        assert_eq!(got, 0xE306_9283);

        // Key + payload tag changes when either key or payload changes.
        let p1 = [0x11u8; 64];
        let mut p2 = p1;
        p2[63] ^= 0x01;
        let t_a = unsafe { yasvara_snap_meta_tag_key_payload(17, p1.as_ptr(), p1.len()) };
        let t_b = unsafe { yasvara_snap_meta_tag_key_payload(17, p2.as_ptr(), p2.len()) };
        let t_c = unsafe { yasvara_snap_meta_tag_key_payload(16, p1.as_ptr(), p1.len()) };
        assert_ne!(t_a, t_b);
        assert_ne!(t_a, t_c);

        // Distinct metadata types produce distinct CRC32C hashes.
        let h_crop = yasvara_snap_meta_type_crc32c(16);
        let h_ds = yasvara_snap_meta_type_crc32c(17);
        assert_ne!(h_crop, h_ds);
    }

    #[test]
    fn test_block_copy_zero_compare_various_sizes() {
        for &len in &[0usize, 1, 3, 12, 16, 17, 44, 63, 64, 65, 128, 512, 1032, 1600] {
            let mut src = [0u8; 1600];
            let mut dst = [0xAAu8; 1600];
            for (i, b) in src[..len].iter_mut().enumerate() {
                *b = (i.wrapping_mul(37) ^ 0x5A) as u8;
            }
            assert_eq!(
                unsafe { yasvara_snap_meta_copy_block(dst.as_mut_ptr(), src.as_ptr(), len) },
                YAS_SNAP_META_OK
            );
            assert_eq!(
                unsafe { yasvara_snap_meta_compare_block(dst.as_ptr(), src.as_ptr(), len) },
                1
            );
            if len > 0 {
                dst[len - 1] ^= 0x01;
                assert_eq!(
                    unsafe { yasvara_snap_meta_compare_block(dst.as_ptr(), src.as_ptr(), len) },
                    0
                );
                assert_eq!(
                    unsafe { yasvara_snap_meta_zero_block(dst.as_mut_ptr(), len) },
                    YAS_SNAP_META_OK
                );
                assert!(dst[..len].iter().all(|&b| b == 0));
            }
        }

        // Overlapping copy works safely (memmove semantics).
        let mut buf = [0u8; 96];
        for (i, b) in buf.iter_mut().enumerate() {
            *b = i as u8;
        }
        assert_eq!(
            unsafe { yasvara_snap_meta_copy_block(buf.as_mut_ptr().add(8), buf.as_ptr(), 64) },
            YAS_SNAP_META_OK
        );
        for i in 0..64 {
            assert_eq!(buf[i + 8], i as u8);
        }

        // Null and > MAX_BLOCK_BYTES rejected.
        let mut dummy = [0u8; 16];
        assert_eq!(
            unsafe { yasvara_snap_meta_copy_block(ptr::null_mut(), dummy.as_ptr(), 16) },
            YAS_SNAP_META_ERR_BAD_VALUE
        );
        assert_eq!(
            unsafe {
                yasvara_snap_meta_copy_block(
                    dummy.as_mut_ptr(),
                    dummy.as_ptr(),
                    MAX_BLOCK_BYTES + 1,
                )
            },
            YAS_SNAP_META_ERR_BAD_VALUE
        );
        assert_eq!(
            unsafe { yasvara_snap_meta_compare_block(ptr::null(), dummy.as_ptr(), 16) },
            -1
        );
    }

    #[test]
    fn test_rect_dataspace_cstr_and_validators() {
        let src_rect = [0i32, 0, 1280, 2772];
        let mut dst_rect = [-1i32; 4];
        assert_eq!(
            unsafe { yasvara_snap_meta_copy_rect16(dst_rect.as_mut_ptr(), src_rect.as_ptr()) },
            YAS_SNAP_META_OK
        );
        assert_eq!(dst_rect, src_rect);
        assert_eq!(
            unsafe { yasvara_snap_meta_validate_crop(dst_rect.as_ptr()) },
            YAS_SNAP_META_OK
        );
        let bad_rect = [100i32, 0, 50, 100];
        assert_eq!(
            unsafe { yasvara_snap_meta_validate_crop(bad_rect.as_ptr()) },
            YAS_SNAP_META_ERR_BAD_VALUE
        );

        let src_ds = [9i32, 1, 16]; // BT2020 / Full / PQ
        let mut dst_ds = [0i32; 3];
        assert_eq!(
            unsafe { yasvara_snap_meta_copy_dataspace(dst_ds.as_mut_ptr(), src_ds.as_ptr()) },
            YAS_SNAP_META_OK
        );
        assert_eq!(dst_ds, src_ds);

        let mut name_buf = [0x7Fi8 as core::ffi::c_char; 8];
        let long_name = b"FrameFX_Luwes_Buffer";
        assert_eq!(
            unsafe {
                yasvara_snap_meta_copy_cstr(
                    name_buf.as_mut_ptr(),
                    name_buf.len(),
                    long_name.as_ptr().cast(),
                    long_name.len(),
                )
            },
            YAS_SNAP_META_OK
        );
        assert_eq!(name_buf[7], 0);
        assert_eq!(name_buf[0], b'F' as core::ffi::c_char);

        let mut total = 0u64;
        assert_eq!(
            unsafe { yasvara_snap_meta_calc_total_size(3000, 4096, 1024, 4096, &mut total) },
            YAS_SNAP_META_OK
        );
        assert_eq!(total, 8192);
        assert_eq!(
            unsafe { yasvara_snap_meta_calc_total_size(3073, 4096, 1024, 4096, &mut total) },
            YAS_SNAP_META_OK
        );
        assert_eq!(total, 12288);
        assert_eq!(
            unsafe { yasvara_snap_meta_calc_total_size(u64::MAX, 1, 0, 4096, &mut total) },
            YAS_SNAP_META_ERR_BAD_VALUE
        );

        assert_eq!(yasvara_snap_meta_validate_custom_region(0, 1024, 1024), YAS_SNAP_META_ERR_UNSUPPORTED);
        assert_eq!(yasvara_snap_meta_validate_custom_region(0x1000, 1024, 1024), YAS_SNAP_META_OK);
        assert_eq!(yasvara_snap_meta_validate_dynamic_hdr(1, 1024, 1024), YAS_SNAP_META_OK);
        assert_eq!(yasvara_snap_meta_validate_dynamic_hdr(1, 1025, 1024), YAS_SNAP_META_ERR_BAD_VALUE);
        assert_eq!(yasvara_snap_meta_validate_cvp(1024, 1024), YAS_SNAP_META_OK);
        assert_eq!(yasvara_snap_meta_validate_cvp(1025, 1024), YAS_SNAP_META_ERR_BAD_VALUE);
    }
}
