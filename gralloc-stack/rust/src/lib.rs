// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! `#![no_std]` zero-allocation ARMv9.2-A hot-path crate for gralloc-stack
//! paths across the 8 Onyx (`SM8735`) gralloc blobs that are NOT already
//! covered by `src/vendor/yasvara/snapalloc-rs/`.

#![cfg_attr(not(test), no_std)]
#![allow(clippy::missing_safety_doc)]

use core::ffi::{c_char, c_void};

#[cfg(all(feature = "standalone", not(test)))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {
        core::hint::spin_loop();
    }
}

// ---------------------------------------------------------------------------
// Verified Onyx (SM8735 / Poco F7) ABI Constants
// ---------------------------------------------------------------------------

pub const YAS_GS_PRIVATE_HANDLE_SIZE: usize = 124;
pub const YAS_GS_PRIVATE_HANDLE_MAGIC: u32 = 0x676d_736d; // 'gmsm'
pub const YAS_GS_NATIVE_HANDLE_HEADER_SIZE: usize = 12;
pub const YAS_GS_METADATA_SIZE: u32 = 30_600;
pub const YAS_GS_CUSTOM_CONTENT_MD_RESERVED_SIZE: u32 = 43_016; // 0xa808
pub const YAS_GS_DEFAULT_NUM_FDS: i32 = 2;
pub const YAS_GS_DEFAULT_NUM_INTS: i32 = 26;
pub const YAS_GS_UBWCP_FORMAT_NUM_FORMATS: u32 = 7;

const MAX_RESERVED_REGION_BYTES: u32 = 64 * 1024 * 1024;
const MAX_HEAP_HINT_BYTES: u64 = 4 * 1024 * 1024 * 1024;
const DEFAULT_PAGE_SIZE: u64 = 4096;

// Android / QTI BufferUsage bits
const USAGE_CPU_READ_MASK: u64 = 0xF;
const USAGE_CPU_WRITE_MASK: u64 = 0xF << 4;
const USAGE_COMPOSER_OVERLAY: u64 = 1 << 11;
const USAGE_PROTECTED: u64 = 1 << 14;
const USAGE_CAMERA_OUTPUT: u64 = 1 << 17;
const USAGE_CAMERA_INPUT: u64 = 1 << 18;
const USAGE_QCOM_PRIVATE_UNCACHED: u64 = 1 << 29;
const USAGE_QCOM_PRIVATE_SECURE_DISPLAY: u64 = 1 << 31;
const USAGE_QCOM_PRIVATE_CDSP: u64 = 1 << 40;
const USAGE_QCOM_PRIVATE_ADSP: u64 = 1 << 41;
const USAGE_QCOM_PRIVATE_QSEECOM: u64 = 1 << 42;

// ---------------------------------------------------------------------------
// Status Codes
// ---------------------------------------------------------------------------

pub const YAS_GS_OK: i32 = 0;
pub const YAS_GS_ERR_NULL: i32 = -1;
pub const YAS_GS_ERR_BAD_SIZE: i32 = -2;
pub const YAS_GS_ERR_BAD_MAGIC: i32 = -3;
pub const YAS_GS_ERR_BAD_VERSION: i32 = -4;
pub const YAS_GS_ERR_BAD_FDS: i32 = -5;
pub const YAS_GS_ERR_BAD_INTS: i32 = -6;
pub const YAS_GS_ERR_BAD_RESERVED: i32 = -7;
pub const YAS_GS_ERR_BAD_LINEAR_SIZE: i32 = -8;
pub const YAS_GS_ERR_BAD_UBWCP_FORMAT: i32 = -9;
pub const YAS_GS_ERR_BAD_VALUE: i32 = -10;
pub const YAS_GS_ERR_OVERFLOW: i32 = -11;
pub const YAS_GS_ERR_UNSUPPORTED: i32 = -12;
pub const YAS_GS_ERR_BAD_FD: i32 = -13;

// ---------------------------------------------------------------------------
// DMA-BUF Heap IDs & Allocation Flags
// ---------------------------------------------------------------------------

pub const YAS_GS_HEAP_UNKNOWN: u32 = 0;
pub const YAS_GS_HEAP_SYSTEM: u32 = 1;
pub const YAS_GS_HEAP_SYSTEM_UNCACHED: u32 = 2;
pub const YAS_GS_HEAP_SYSTEM_MOVABLE: u32 = 3;
pub const YAS_GS_HEAP_SECURE_DISPLAY: u32 = 4;
pub const YAS_GS_HEAP_SECURE_PIXEL: u32 = 5;
pub const YAS_GS_HEAP_QSEECOM: u32 = 6;
pub const YAS_GS_HEAP_CAMERA: u32 = 7;
pub const YAS_GS_HEAP_CAMERA_PREVIEW: u32 = 8;
pub const YAS_GS_HEAP_ADSP: u32 = 9;
pub const YAS_GS_HEAP_SECURE_CDSP: u32 = 10;
pub const YAS_GS_HEAP_CDSP: u32 = 11;
pub const YAS_GS_HEAP_UBWCP: u32 = 12;
pub const YAS_GS_HEAP_DISPLAY: u32 = 13;

pub const YAS_GS_ALLOC_FLAG_NONE: u32 = 0;
pub const YAS_GS_ALLOC_FLAG_CACHED: u32 = 1 << 0;
pub const YAS_GS_ALLOC_FLAG_UNCACHED: u32 = 1 << 1;
pub const YAS_GS_ALLOC_FLAG_SECURE: u32 = 1 << 2;
pub const YAS_GS_ALLOC_FLAG_PROTECTED: u32 = 1 << 3;
pub const YAS_GS_ALLOC_FLAG_CONTIGUOUS: u32 = 1 << 4;
pub const YAS_GS_ALLOC_FLAG_MOVABLE: u32 = 1 << 5;
pub const YAS_GS_ALLOC_FLAG_UBWCP: u32 = 1 << 6;
pub const YAS_GS_ALLOC_FLAG_SMMU_PROXY: u32 = 1 << 7;

// ---------------------------------------------------------------------------
// libmemutils VM Types
// ---------------------------------------------------------------------------

pub const YAS_GS_VM_HLOS: u32 = 0;
pub const YAS_GS_VM_TRUSTED_VM: u32 = 1;
pub const YAS_GS_VM_TUI_DEMURA: u32 = 2;
pub const YAS_GS_VM_CP_PIXEL: u32 = 3;

const MEMBUF_V1_VALID_HINT_MASK: u32 = 0x0000_0001; // trusted_ui
const MEMBUF_V2_VALID_HINT_MASK: u32 = 0x0000_0007; // trusted_ui | tui_demura

// ---------------------------------------------------------------------------
// C-ABI POD Structs
// ---------------------------------------------------------------------------

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct YasGsPrivateHandleView {
    pub version: i32,
    pub num_fds: i32,
    pub num_ints: i32,
    pub magic: u32,
    pub size: u32,
    pub reserved_size: u32,
    pub custom_content_md_reserved_size: u32,
    pub linear_size: u32,
    pub ubwcp_format: u32,
    pub flags: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct YasGsHeapPlan {
    pub heap_id: u32,
    pub fallback_heap_id: u32,
    pub alloc_flags: u32,
    pub align_bytes: u32,
    pub is_secure: u8,
    pub is_uncached: u8,
    pub use_ubwcp: u8,
    pub needs_smmu_proxy: u8,
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

#[inline(always)]
const fn is_power_of_two_u64(x: u64) -> bool {
    x != 0 && (x & (x - 1)) == 0
}

#[inline(always)]
fn align_up_u64(value: u64, align: u64) -> Option<u64> {
    if !is_power_of_two_u64(align) {
        return None;
    }
    let mask = align - 1;
    value.checked_add(mask).map(|v| v & !mask)
}

#[inline(always)]
fn read_i32_le(bytes: &[u8], offset: usize) -> Option<i32> {
    let end = offset.checked_add(4)?;
    let slice = bytes.get(offset..end)?;
    Some(i32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

#[inline(always)]
fn read_u32_le(bytes: &[u8], offset: usize) -> Option<u32> {
    let end = offset.checked_add(4)?;
    let slice = bytes.get(offset..end)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

// ---------------------------------------------------------------------------
// 1. Onyx `private_handle_t` (124 B) Zero-Copy ABI Validation
// ---------------------------------------------------------------------------

#[no_mangle]
pub unsafe extern "C" fn yas_gs_validate_private_handle_raw(
    raw_ptr: *const u8,
    raw_len: usize,
    magic_offset: usize,
    expected_version: i32,
    expected_num_fds: i32,
    expected_num_ints: i32,
) -> i32 {
    if raw_ptr.is_null() {
        return YAS_GS_ERR_NULL;
    }
    if raw_len != YAS_GS_PRIVATE_HANDLE_SIZE {
        return YAS_GS_ERR_BAD_SIZE;
    }
    if magic_offset < YAS_GS_NATIVE_HANDLE_HEADER_SIZE
        || magic_offset.saturating_add(4) > raw_len
        || (magic_offset & 3) != 0
    {
        return YAS_GS_ERR_BAD_VALUE;
    }

    let bytes = core::slice::from_raw_parts(raw_ptr, raw_len);

    let version = match read_i32_le(bytes, 0) {
        Some(v) => v,
        None => return YAS_GS_ERR_BAD_SIZE,
    };
    if version != expected_version {
        return YAS_GS_ERR_BAD_VERSION;
    }

    let num_fds = match read_i32_le(bytes, 4) {
        Some(v) => v,
        None => return YAS_GS_ERR_BAD_SIZE,
    };
    if num_fds != expected_num_fds || num_fds <= 0 {
        return YAS_GS_ERR_BAD_FDS;
    }

    let num_ints = match read_i32_le(bytes, 8) {
        Some(v) => v,
        None => return YAS_GS_ERR_BAD_SIZE,
    };
    if num_ints != expected_num_ints || num_ints <= 0 {
        return YAS_GS_ERR_BAD_INTS;
    }

    let magic = match read_u32_le(bytes, magic_offset) {
        Some(v) => v,
        None => return YAS_GS_ERR_BAD_SIZE,
    };
    if magic != YAS_GS_PRIVATE_HANDLE_MAGIC {
        return YAS_GS_ERR_BAD_MAGIC;
    }

    YAS_GS_OK
}

#[no_mangle]
pub unsafe extern "C" fn yas_gs_validate_private_handle_view(
    view: *const YasGsPrivateHandleView,
    expected_version: i32,
    expected_num_fds: i32,
    expected_num_ints: i32,
    require_exact_custom_md: bool,
) -> i32 {
    if view.is_null() {
        return YAS_GS_ERR_NULL;
    }
    let v = &*view;

    if v.magic != YAS_GS_PRIVATE_HANDLE_MAGIC {
        return YAS_GS_ERR_BAD_MAGIC;
    }
    if v.version != expected_version {
        return YAS_GS_ERR_BAD_VERSION;
    }
    if v.num_fds != expected_num_fds || v.num_fds <= 0 {
        return YAS_GS_ERR_BAD_FDS;
    }
    if v.num_ints != expected_num_ints || v.num_ints <= 0 {
        return YAS_GS_ERR_BAD_INTS;
    }
    if v.size == 0 {
        return YAS_GS_ERR_BAD_SIZE;
    }
    if v.reserved_size > MAX_RESERVED_REGION_BYTES {
        return YAS_GS_ERR_BAD_RESERVED;
    }
    if require_exact_custom_md {
        if v.custom_content_md_reserved_size != YAS_GS_CUSTOM_CONTENT_MD_RESERVED_SIZE {
            return YAS_GS_ERR_BAD_RESERVED;
        }
    } else if v.custom_content_md_reserved_size != 0
        && v.custom_content_md_reserved_size != YAS_GS_CUSTOM_CONTENT_MD_RESERVED_SIZE
    {
        return YAS_GS_ERR_BAD_RESERVED;
    }
    if v.linear_size > v.size {
        return YAS_GS_ERR_BAD_LINEAR_SIZE;
    }
    if v.ubwcp_format >= YAS_GS_UBWCP_FORMAT_NUM_FORMATS {
        return YAS_GS_ERR_BAD_UBWCP_FORMAT;
    }

    YAS_GS_OK
}

#[no_mangle]
pub unsafe extern "C" fn yas_gs_private_handle_meta_total_bytes(
    reserved_size: u32,
    custom_content_md_reserved_size: u32,
    page_size: u64,
    out_total_bytes: *mut u64,
) -> i32 {
    if out_total_bytes.is_null() {
        return YAS_GS_ERR_NULL;
    }
    if !is_power_of_two_u64(page_size) {
        return YAS_GS_ERR_BAD_VALUE;
    }
    let sum = match (YAS_GS_METADATA_SIZE as u64)
        .checked_add(reserved_size as u64)
        .and_then(|s| s.checked_add(custom_content_md_reserved_size as u64))
    {
        Some(v) => v,
        None => return YAS_GS_ERR_OVERFLOW,
    };
    let aligned = match align_up_u64(sum, page_size) {
        Some(v) => v,
        None => return YAS_GS_ERR_OVERFLOW,
    };
    *out_total_bytes = aligned;
    YAS_GS_OK
}

// ---------------------------------------------------------------------------
// 2. DMA-BUF Heap Selection & Allocation Flag Mapping (`libgralloccore`)
// ---------------------------------------------------------------------------

static HEAP_NAME_SYSTEM: &[u8] = b"qcom,system\0";
static HEAP_NAME_SYSTEM_UNCACHED: &[u8] = b"system-uncached\0";
static HEAP_NAME_SYSTEM_MOVABLE: &[u8] = b"qcom,system-movable\0";
static HEAP_NAME_SECURE_DISPLAY: &[u8] = b"qcom,cp_sec_display\0";
static HEAP_NAME_SECURE_PIXEL: &[u8] = b"qcom,secure-pixel\0";
static HEAP_NAME_QSEECOM: &[u8] = b"qcom,qseecom\0";
static HEAP_NAME_CAMERA: &[u8] = b"qcom,cp_camera\0";
static HEAP_NAME_CAMERA_PREVIEW: &[u8] = b"qcom,cp_camera_preview\0";
static HEAP_NAME_ADSP: &[u8] = b"qcom,adsp\0";
static HEAP_NAME_SECURE_CDSP: &[u8] = b"qcom,secure-cdsp\0";
static HEAP_NAME_CDSP: &[u8] = b"qcom,cp_cdsp\0";
static HEAP_NAME_UBWCP: &[u8] = b"qcom,ubwcp\0";
static HEAP_NAME_DISPLAY: &[u8] = b"qcom,display\0";

#[no_mangle]
pub unsafe extern "C" fn yas_gs_dmabuf_heap_name(
    heap_id: u32,
    out_len: *mut usize,
) -> *const c_char {
    let bytes: &'static [u8] = match heap_id {
        YAS_GS_HEAP_SYSTEM => HEAP_NAME_SYSTEM,
        YAS_GS_HEAP_SYSTEM_UNCACHED => HEAP_NAME_SYSTEM_UNCACHED,
        YAS_GS_HEAP_SYSTEM_MOVABLE => HEAP_NAME_SYSTEM_MOVABLE,
        YAS_GS_HEAP_SECURE_DISPLAY => HEAP_NAME_SECURE_DISPLAY,
        YAS_GS_HEAP_SECURE_PIXEL => HEAP_NAME_SECURE_PIXEL,
        YAS_GS_HEAP_QSEECOM => HEAP_NAME_QSEECOM,
        YAS_GS_HEAP_CAMERA => HEAP_NAME_CAMERA,
        YAS_GS_HEAP_CAMERA_PREVIEW => HEAP_NAME_CAMERA_PREVIEW,
        YAS_GS_HEAP_ADSP => HEAP_NAME_ADSP,
        YAS_GS_HEAP_SECURE_CDSP => HEAP_NAME_SECURE_CDSP,
        YAS_GS_HEAP_CDSP => HEAP_NAME_CDSP,
        YAS_GS_HEAP_UBWCP => HEAP_NAME_UBWCP,
        YAS_GS_HEAP_DISPLAY => HEAP_NAME_DISPLAY,
        _ => return core::ptr::null(),
    };
    if !out_len.is_null() {
        *out_len = bytes.len() - 1;
    }
    bytes.as_ptr() as *const c_char
}

#[no_mangle]
pub extern "C" fn yas_gs_map_alloc_flags(
    usage: u64,
    is_secure_heap: bool,
    is_uncached: bool,
    force_contiguous: bool,
    use_ubwcp: bool,
    movable: bool,
) -> u32 {
    let mut flags = YAS_GS_ALLOC_FLAG_NONE;
    if is_uncached || (usage & USAGE_QCOM_PRIVATE_UNCACHED) != 0 {
        flags |= YAS_GS_ALLOC_FLAG_UNCACHED;
    } else if !is_secure_heap && (usage & (USAGE_CPU_READ_MASK | USAGE_CPU_WRITE_MASK)) != 0 {
        flags |= YAS_GS_ALLOC_FLAG_CACHED;
    }

    if is_secure_heap {
        flags |= YAS_GS_ALLOC_FLAG_SECURE;
    }
    if (usage & USAGE_PROTECTED) != 0 {
        flags |= YAS_GS_ALLOC_FLAG_PROTECTED;
    }
    if force_contiguous {
        flags |= YAS_GS_ALLOC_FLAG_CONTIGUOUS;
    }
    if movable && !is_secure_heap && !is_uncached {
        flags |= YAS_GS_ALLOC_FLAG_MOVABLE;
    }
    if use_ubwcp {
        flags |= YAS_GS_ALLOC_FLAG_UBWCP;
    }
    if is_secure_heap && (usage & (USAGE_PROTECTED | USAGE_QCOM_PRIVATE_SECURE_DISPLAY)) != 0 {
        flags |= YAS_GS_ALLOC_FLAG_SMMU_PROXY;
    }
    flags
}

#[no_mangle]
pub unsafe extern "C" fn yas_gs_select_dmabuf_heap(
    usage: u64,
    _format: u32,
    ubwcp_enabled: bool,
    secure_preview_only: bool,
    system_movable_enabled: bool,
    out_plan: *mut YasGsHeapPlan,
) -> i32 {
    if out_plan.is_null() {
        return YAS_GS_ERR_NULL;
    }

    let is_protected = (usage & USAGE_PROTECTED) != 0;
    let is_sec_disp = (usage & USAGE_QCOM_PRIVATE_SECURE_DISPLAY) != 0;
    let is_qseecom = (usage & USAGE_QCOM_PRIVATE_QSEECOM) != 0;
    let is_camera = (usage & (USAGE_CAMERA_OUTPUT | USAGE_CAMERA_INPUT)) != 0;
    let is_adsp = (usage & USAGE_QCOM_PRIVATE_ADSP) != 0;
    let is_cdsp = (usage & USAGE_QCOM_PRIVATE_CDSP) != 0;
    let is_uncached = (usage & USAGE_QCOM_PRIVATE_UNCACHED) != 0;
    let is_display_only = (usage & USAGE_COMPOSER_OVERLAY) != 0
        && (usage & (USAGE_CPU_READ_MASK | USAGE_CPU_WRITE_MASK)) == 0;

    let (heap_id, fallback_heap_id, is_secure, force_contig, align_bytes) = if is_sec_disp {
        (YAS_GS_HEAP_SECURE_DISPLAY, YAS_GS_HEAP_SECURE_PIXEL, true, true, 1024 * 1024)
    } else if is_qseecom {
        (YAS_GS_HEAP_QSEECOM, YAS_GS_HEAP_SYSTEM, true, true, 4096)
    } else if is_protected && is_camera {
        if secure_preview_only {
            (YAS_GS_HEAP_CAMERA_PREVIEW, YAS_GS_HEAP_CAMERA, true, true, 1024 * 1024)
        } else {
            (YAS_GS_HEAP_CAMERA, YAS_GS_HEAP_SECURE_PIXEL, true, true, 1024 * 1024)
        }
    } else if is_protected && is_cdsp {
        (YAS_GS_HEAP_SECURE_CDSP, YAS_GS_HEAP_SECURE_PIXEL, true, true, 1024 * 1024)
    } else if is_protected {
        (YAS_GS_HEAP_SECURE_PIXEL, YAS_GS_HEAP_SECURE_DISPLAY, true, true, 1024 * 1024)
    } else if is_adsp {
        (YAS_GS_HEAP_ADSP, YAS_GS_HEAP_SYSTEM, false, false, 4096)
    } else if is_cdsp {
        (YAS_GS_HEAP_CDSP, YAS_GS_HEAP_SYSTEM, false, false, 4096)
    } else if ubwcp_enabled && !is_uncached {
        (YAS_GS_HEAP_UBWCP, YAS_GS_HEAP_SYSTEM, false, false, 4096)
    } else if is_uncached {
        (YAS_GS_HEAP_SYSTEM_UNCACHED, YAS_GS_HEAP_SYSTEM, false, false, 4096)
    } else if is_display_only {
        (YAS_GS_HEAP_DISPLAY, YAS_GS_HEAP_SYSTEM, false, false, 4096)
    } else if system_movable_enabled {
        (YAS_GS_HEAP_SYSTEM_MOVABLE, YAS_GS_HEAP_SYSTEM, false, false, 4096)
    } else {
        (YAS_GS_HEAP_SYSTEM, YAS_GS_HEAP_SYSTEM, false, false, 4096)
    };

    let use_ubwcp = heap_id == YAS_GS_HEAP_UBWCP;
    let movable = heap_id == YAS_GS_HEAP_SYSTEM_MOVABLE;
    let alloc_flags = yas_gs_map_alloc_flags(
        usage,
        is_secure,
        is_uncached,
        force_contig,
        use_ubwcp,
        movable,
    );

    *out_plan = YasGsHeapPlan {
        heap_id,
        fallback_heap_id,
        alloc_flags,
        align_bytes,
        is_secure: is_secure as u8,
        is_uncached: is_uncached as u8,
        use_ubwcp: use_ubwcp as u8,
        needs_smmu_proxy: ((alloc_flags & YAS_GS_ALLOC_FLAG_SMMU_PROXY) != 0) as u8,
    };
    YAS_GS_OK
}

// ---------------------------------------------------------------------------
// 3. `libmemutils` Pure-Logic Fast Paths (`MemBufImplV1` / `MemBufImplV2`)
// ---------------------------------------------------------------------------

static VM_NAME_HLOS: &[u8] = b"qcom,hlos\0";
static VM_NAME_TRUSTED: &[u8] = b"qcom,trusted_vm\0";
static VM_NAME_TUI_DEMURA: &[u8] = b"qcom,tui_demura\0";
static VM_NAME_CP_PIXEL: &[u8] = b"qcom,cp_pixel\0";

#[no_mangle]
pub unsafe extern "C" fn yas_gs_membuf_vm_name(
    vm_type: u32,
    out_len: *mut usize,
) -> *const c_char {
    let bytes: &'static [u8] = match vm_type {
        YAS_GS_VM_HLOS => VM_NAME_HLOS,
        YAS_GS_VM_TRUSTED_VM => VM_NAME_TRUSTED,
        YAS_GS_VM_TUI_DEMURA => VM_NAME_TUI_DEMURA,
        YAS_GS_VM_CP_PIXEL => VM_NAME_CP_PIXEL,
        _ => return core::ptr::null(),
    };
    if !out_len.is_null() {
        *out_len = bytes.len() - 1;
    }
    bytes.as_ptr() as *const c_char
}

#[no_mangle]
pub extern "C" fn yas_gs_membuf_vm_perm_mask(bitset3: u32) -> u32 {
    bitset3 & 0x7
}

#[no_mangle]
pub extern "C" fn yas_gs_membuf_validate_usage_hints(usage_hints: u32, is_v2: bool) -> bool {
    let mask = if is_v2 {
        MEMBUF_V2_VALID_HINT_MASK
    } else {
        MEMBUF_V1_VALID_HINT_MASK
    };
    usage_hints != 0 && (usage_hints & !mask) == 0
}

#[no_mangle]
pub unsafe extern "C" fn yas_gs_membuf_align_heap_size(
    requested_bytes: u64,
    page_size: u64,
    align_bytes: u64,
    out_aligned_bytes: *mut u64,
) -> i32 {
    if out_aligned_bytes.is_null() {
        return YAS_GS_ERR_NULL;
    }
    if requested_bytes == 0 || requested_bytes > MAX_HEAP_HINT_BYTES {
        return YAS_GS_ERR_BAD_SIZE;
    }
    let eff_page = if page_size == 0 { DEFAULT_PAGE_SIZE } else { page_size };
    let eff_align = if align_bytes == 0 { eff_page } else { align_bytes };
    if !is_power_of_two_u64(eff_page) || !is_power_of_two_u64(eff_align) {
        return YAS_GS_ERR_BAD_VALUE;
    }
    let max_align = if eff_align > eff_page { eff_align } else { eff_page };
    let aligned = match align_up_u64(requested_bytes, max_align) {
        Some(v) if v <= MAX_HEAP_HINT_BYTES => v,
        _ => return YAS_GS_ERR_OVERFLOW,
    };
    *out_aligned_bytes = aligned;
    YAS_GS_OK
}

#[no_mangle]
pub extern "C" fn yas_gs_membuf_validate_transfer(
    fd: i32,
    memparcel_handle: i64,
    is_import: bool,
) -> i32 {
    if is_import {
        if memparcel_handle < 0 {
            return YAS_GS_ERR_BAD_VALUE;
        }
    } else if fd < 0 {
        return YAS_GS_ERR_BAD_FD;
    }
    YAS_GS_OK
}

// ---------------------------------------------------------------------------
// 4. `libcom.xiaomi.grallocutils` Wrapper Pre-Validation Fast Paths
// ---------------------------------------------------------------------------

#[no_mangle]
pub extern "C" fn yas_gs_xiaomi_validate_alloc_req(
    width: u32,
    height: u32,
    format: i32,
    usage: u64,
    max_dim: u32,
) -> i32 {
    if width == 0 || height == 0 || format <= 0 || usage == 0 {
        return YAS_GS_ERR_BAD_VALUE;
    }
    if max_dim > 0 && (width > max_dim || height > max_dim) {
        return YAS_GS_ERR_BAD_SIZE;
    }
    YAS_GS_OK
}

#[no_mangle]
pub extern "C" fn yas_gs_xiaomi_validate_handle_query(
    handle_ptr: *const c_void,
    out_val_ptr: *const u64,
) -> i32 {
    if handle_ptr.is_null() || out_val_ptr.is_null() {
        return YAS_GS_ERR_NULL;
    }
    YAS_GS_OK
}

#[no_mangle]
pub extern "C" fn yas_gs_xiaomi_validate_lock_args(
    handle_ptr: *const c_void,
    usage: u64,
    vaddr_out_ptr: *const *const c_void,
) -> i32 {
    if handle_ptr.is_null() || vaddr_out_ptr.is_null() {
        return YAS_GS_ERR_NULL;
    }
    if (usage & (USAGE_CPU_READ_MASK | USAGE_CPU_WRITE_MASK)) == 0 {
        return YAS_GS_ERR_BAD_VALUE;
    }
    YAS_GS_OK
}

#[no_mangle]
pub unsafe extern "C" fn yas_gs_xiaomi_estimate_min_buf_bytes(
    width: u32,
    height: u32,
    bpp_bytes: u32,
    page_size: u64,
    out_bytes: *mut u64,
) -> i32 {
    if out_bytes.is_null() {
        return YAS_GS_ERR_NULL;
    }
    if width == 0 || height == 0 || bpp_bytes == 0 || bpp_bytes > 16 {
        return YAS_GS_ERR_BAD_VALUE;
    }
    let eff_page = if page_size == 0 { DEFAULT_PAGE_SIZE } else { page_size };
    if !is_power_of_two_u64(eff_page) {
        return YAS_GS_ERR_BAD_VALUE;
    }
    let raw = match (width as u64)
        .checked_mul(height as u64)
        .and_then(|px| px.checked_mul(bpp_bytes as u64))
    {
        Some(v) => v,
        None => return YAS_GS_ERR_OVERFLOW,
    };
    let aligned = match align_up_u64(raw, eff_page) {
        Some(v) => v,
        None => return YAS_GS_ERR_OVERFLOW,
    };
    *out_bytes = aligned;
    YAS_GS_OK
}

// ---------------------------------------------------------------------------
// Host Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_validate_private_handle_raw_onyx() {
        let mut raw = [0u8; YAS_GS_PRIVATE_HANDLE_SIZE];
        raw[0..4].copy_from_slice(&12i32.to_le_bytes());
        raw[4..8].copy_from_slice(&YAS_GS_DEFAULT_NUM_FDS.to_le_bytes());
        raw[8..12].copy_from_slice(&YAS_GS_DEFAULT_NUM_INTS.to_le_bytes());
        raw[20..24].copy_from_slice(&YAS_GS_PRIVATE_HANDLE_MAGIC.to_le_bytes());

        unsafe {
            assert_eq!(
                yas_gs_validate_private_handle_raw(raw.as_ptr(), raw.len(), 20, 12, 2, 26),
                YAS_GS_OK
            );
            assert_eq!(
                yas_gs_validate_private_handle_raw(raw.as_ptr(), 108, 20, 12, 2, 26),
                YAS_GS_ERR_BAD_SIZE
            );
            raw[20..24].copy_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
            assert_eq!(
                yas_gs_validate_private_handle_raw(raw.as_ptr(), raw.len(), 20, 12, 2, 26),
                YAS_GS_ERR_BAD_MAGIC
            );
        }
    }

    #[test]
    fn test_validate_private_handle_view_and_meta_total() {
        let view = YasGsPrivateHandleView {
            version: 12,
            num_fds: 2,
            num_ints: 26,
            magic: YAS_GS_PRIVATE_HANDLE_MAGIC,
            size: 16 * 1024 * 1024,
            reserved_size: 4096,
            custom_content_md_reserved_size: YAS_GS_CUSTOM_CONTENT_MD_RESERVED_SIZE,
            linear_size: 8 * 1024 * 1024,
            ubwcp_format: 1,
            flags: 0,
        };
        unsafe {
            assert_eq!(
                yas_gs_validate_private_handle_view(&view, 12, 2, 26, true),
                YAS_GS_OK
            );
            let mut total = 0u64;
            assert_eq!(
                yas_gs_private_handle_meta_total_bytes(
                    4096,
                    YAS_GS_CUSTOM_CONTENT_MD_RESERVED_SIZE,
                    4096,
                    &mut total
                ),
                YAS_GS_OK
            );
            // 30600 + 4096 + 43016 = 77712 -> page aligned = 77824
            assert_eq!(total, 77_824);
        }
    }

    #[test]
    fn test_select_dmabuf_heap_and_names() {
        let mut plan = YasGsHeapPlan::default();
        unsafe {
            assert_eq!(
                yas_gs_select_dmabuf_heap(
                    USAGE_PROTECTED | USAGE_CAMERA_OUTPUT,
                    0,
                    false,
                    true,
                    false,
                    &mut plan
                ),
                YAS_GS_OK
            );
            assert_eq!(plan.heap_id, YAS_GS_HEAP_CAMERA_PREVIEW);
            assert_eq!(plan.is_secure, 1);
            assert_eq!(plan.needs_smmu_proxy, 1);

            let mut len = 0usize;
            let name_ptr = yas_gs_dmabuf_heap_name(plan.heap_id, &mut len);
            assert!(!name_ptr.is_null());
            assert_eq!(len, "qcom,cp_camera_preview".len());
        }
    }

    #[test]
    fn test_membuf_and_xiaomi_fast_paths() {
        assert_eq!(yas_gs_membuf_vm_perm_mask(0xFF), 0x7);
        assert!(yas_gs_membuf_validate_usage_hints(0x1, false));
        assert!(!yas_gs_membuf_validate_usage_hints(0x2, false));
        assert!(yas_gs_membuf_validate_usage_hints(0x2, true));
        assert_eq!(yas_gs_membuf_validate_transfer(5, -1, false), YAS_GS_OK);
        assert_eq!(yas_gs_membuf_validate_transfer(-1, 42, true), YAS_GS_OK);
        assert_eq!(yas_gs_membuf_validate_transfer(-1, -1, false), YAS_GS_ERR_BAD_FD);

        assert_eq!(yas_gs_xiaomi_validate_alloc_req(1920, 1080, 1, 0x300, 16384), YAS_GS_OK);
        assert_eq!(yas_gs_xiaomi_validate_alloc_req(0, 1080, 1, 0x300, 16384), YAS_GS_ERR_BAD_VALUE);
        let mut est = 0u64;
        unsafe {
            assert_eq!(yas_gs_xiaomi_estimate_min_buf_bytes(1920, 1080, 4, 4096, &mut est), YAS_GS_OK);
            assert_eq!(est, 8_294_400);
        }
    }
}
