// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! C ABI exports matching `include/yasvara_hw.h`.

use core::ffi::{c_char, CStr};
use core::slice;

use crate::caps::CpuCaps;
use crate::gpu::{GpuCaps, GpuVendor, QcomExtensionFlags};
use crate::simd;

/// Populates `*out` with runtime CPU ISA capabilities.
#[no_mangle]
pub unsafe extern "C" fn yasvara_hw_detect_caps(out: *mut CpuCaps) {
    if out.is_null() {
        return;
    }
    *out = CpuCaps::detect();
}

/// Computes hardware-accelerated CRC32 IEEE (`0xEDB88320`) with PMULL folding and scalar fallback.
#[no_mangle]
pub unsafe extern "C" fn yasvara_hw_crc32(seed: u32, data: *const u8, len: usize) -> u32 {
    if data.is_null() || len == 0 {
        return seed;
    }
    let slice_in = slice::from_raw_parts(data, len);
    simd::crc32_hw(seed, slice_in)
}

/// Computes hardware-accelerated CRC32C (Castagnoli) with PMULL folding and scalar fallback.
#[no_mangle]
pub unsafe extern "C" fn yasvara_hw_crc32c(seed: u32, data: *const u8, len: usize) -> u32 {
    if data.is_null() || len == 0 {
        return seed;
    }
    let slice_in = slice::from_raw_parts(data, len);
    simd::crc32c_hw(seed, slice_in)
}

/// Encodes `in[0..in_len]` as lowercase ASCII hex into `out[0..out_cap]`.
#[no_mangle]
pub unsafe extern "C" fn yasvara_hw_hex_encode(
    input: *const u8,
    in_len: usize,
    out: *mut u8,
    out_cap: usize,
) -> i32 {
    if in_len == 0 {
        return 0;
    }
    if input.is_null() || out.is_null() {
        return -1;
    }
    let src = slice::from_raw_parts(input, in_len);
    let dst = slice::from_raw_parts_mut(out, out_cap);
    match simd::hex_encode_neon(src, dst) {
        Some(n) if n <= i32::MAX as usize => n as i32,
        _ => -1,
    }
}

/// Decodes ASCII hex `in[0..in_len]` into raw bytes in `out[0..out_cap]`.
#[no_mangle]
pub unsafe extern "C" fn yasvara_hw_hex_decode(
    input: *const u8,
    in_len: usize,
    out: *mut u8,
    out_cap: usize,
) -> i32 {
    if in_len == 0 {
        return 0;
    }
    if input.is_null() || out.is_null() {
        return -1;
    }
    let src = slice::from_raw_parts(input, in_len);
    let dst = slice::from_raw_parts_mut(out, out_cap);
    match simd::hex_decode_neon(src, dst) {
        Some(n) if n <= i32::MAX as usize => n as i32,
        _ => -1,
    }
}

/// Decodes 3GPP TS 31.102 EF_IMSI BCD bytes into ASCII digits in `out[0..out_cap]`.
#[no_mangle]
pub unsafe extern "C" fn yasvara_hw_bcd_imsi(
    input: *const u8,
    in_len: usize,
    out: *mut u8,
    out_cap: usize,
) -> i32 {
    if input.is_null() || out.is_null() || in_len == 0 {
        return -1;
    }
    let src = slice::from_raw_parts(input, in_len);
    let dst = slice::from_raw_parts_mut(out, out_cap);
    match simd::bcd_decode_imsi_neon(src, dst) {
        Some(n) if n <= i32::MAX as usize => n as i32,
        _ => -1,
    }
}

/// Decodes 3GPP TS 31.102 EF_ICCID swapped-nibble BCD bytes into ASCII digits in `out[0..out_cap]`.
#[no_mangle]
pub unsafe extern "C" fn yasvara_hw_bcd_iccid(
    input: *const u8,
    in_len: usize,
    out: *mut u8,
    out_cap: usize,
) -> i32 {
    if input.is_null() || out.is_null() || in_len == 0 {
        return -1;
    }
    let src = slice::from_raw_parts(input, in_len);
    let dst = slice::from_raw_parts_mut(out, out_cap);
    match simd::bcd_decode_iccid_neon(src, dst) {
        Some(n) if n <= i32::MAX as usize => n as i32,
        _ => -1,
    }
}

/// Trims ASCII whitespace from a label while preserving internal `0x20` spaces.
#[no_mangle]
pub unsafe extern "C" fn yasvara_hw_trim_label(
    input: *const u8,
    in_len: usize,
    out: *mut u8,
    out_cap: usize,
) -> i32 {
    if in_len == 0 {
        return 0;
    }
    if input.is_null() || out.is_null() {
        return -1;
    }
    let src = slice::from_raw_parts(input, in_len);
    let dst = slice::from_raw_parts_mut(out, out_cap);
    match simd::trim_ascii_label(src) {
        Some(trimmed) if trimmed.len() <= dst.len() && trimmed.len() <= i32::MAX as usize => {
            dst[..trimmed.len()].copy_from_slice(trimmed);
            trimmed.len() as i32
        }
        _ => -1,
    }
}

/// Trims ASCII whitespace from an identifier, rejecting internal spaces and control/DEL chars.
#[no_mangle]
pub unsafe extern "C" fn yasvara_hw_trim_id(
    input: *const u8,
    in_len: usize,
    out: *mut u8,
    out_cap: usize,
) -> i32 {
    if in_len == 0 {
        return 0;
    }
    if input.is_null() || out.is_null() {
        return -1;
    }
    let src = slice::from_raw_parts(input, in_len);
    let dst = slice::from_raw_parts_mut(out, out_cap);
    match simd::trim_ascii_id(src) {
        Some(trimmed) if trimmed.len() <= dst.len() && trimmed.len() <= i32::MAX as usize => {
            dst[..trimmed.len()].copy_from_slice(trimmed);
            trimmed.len() as i32
        }
        _ => -1,
    }
}

/// Probes Vulkan device extension C-strings and populates `*out` with [`GpuCaps`].
///
/// Safe no-op if `out` is NULL. If `ext_names` is NULL or `ext_count == 0`,
/// populates `*out` with portable fallback defaults.
#[no_mangle]
pub unsafe extern "C" fn yasvara_hw_gpu_probe_vk_ext(
    ext_names: *const *const c_char,
    ext_count: usize,
    out: *mut GpuCaps,
) {
    if out.is_null() {
        return;
    }
    if ext_names.is_null() || ext_count == 0 {
        *out = GpuCaps::portable_default();
        return;
    }

    let ptrs = slice::from_raw_parts(ext_names, ext_count);
    let mut flags = QcomExtensionFlags::default();
    let mut saw_arm_ext = false;

    for &ptr in ptrs {
        if ptr.is_null() {
            continue;
        }
        if let Ok(ext) = CStr::from_ptr(ptr).to_str() {
            flags.record_extension(ext);
            if ext.starts_with("VK_ARM_") {
                saw_arm_ext = true;
            }
        }
    }

    let vendor = if flags.has_any_qcom() {
        GpuVendor::Qualcomm
    } else if saw_arm_ext {
        GpuVendor::Arm
    } else {
        GpuVendor::Unknown
    };

    *out = GpuCaps::from_parts(vendor, flags);
}

/// Returns `true` if `caps` indicates Qualcomm tile/render-pass optimization support.
/// Returns `false` if `caps` is NULL.
#[no_mangle]
pub unsafe extern "C" fn yasvara_hw_gpu_has_qcom_tile_ops(caps: *const GpuCaps) -> bool {
    if caps.is_null() {
        return false;
    }
    (*caps).has_qcom_tile_ops()
}

/// Returns `true` if `caps` indicates `AHardwareBuffer` zero-copy import/export support.
/// Returns `false` if `caps` is NULL.
#[no_mangle]
pub unsafe extern "C" fn yasvara_hw_gpu_ahb_zerocopy_supported(caps: *const GpuCaps) -> bool {
    if caps.is_null() {
        return false;
    }
    (*caps).ahb_zerocopy_supported()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ffi_roundtrip_smoke() {
        unsafe {
            let mut caps = CpuCaps::default();
            yasvara_hw_detect_caps(&mut caps);

            let crc_ieee = yasvara_hw_crc32(0, b"123456789".as_ptr(), 9);
            assert_eq!(crc_ieee, 0xCBF4_3926);

            let crc = yasvara_hw_crc32c(0, b"123456789".as_ptr(), 9);
            assert_eq!(crc, 0xE306_9283);

            let raw = b"\xde\xad\xbe\xef";
            let mut hex = [0u8; 8];
            assert_eq!(yasvara_hw_hex_encode(raw.as_ptr(), raw.len(), hex.as_mut_ptr(), hex.len()), 8);
            assert_eq!(&hex, b"deadbeef");

            let mut decoded = [0u8; 4];
            assert_eq!(yasvara_hw_hex_decode(hex.as_ptr(), hex.len(), decoded.as_mut_ptr(), decoded.len()), 4);
            assert_eq!(&decoded, raw);

            let mut label_out = [0u8; 32];
            let label_in = b"  Telkomsel 5G \r\n";
            let n = yasvara_hw_trim_label(label_in.as_ptr(), label_in.len(), label_out.as_mut_ptr(), label_out.len());
            assert_eq!(n, 12);
            assert_eq!(&label_out[..12], b"Telkomsel 5G");
        }
    }

    #[test]
    fn ffi_gpu_probe_and_fallback() {
        unsafe {
            let mut gpu = GpuCaps::default();
            yasvara_hw_gpu_probe_vk_ext(core::ptr::null(), 0, &mut gpu);
            assert!(gpu.portable_fallback);
            assert!(!yasvara_hw_gpu_has_qcom_tile_ops(&gpu));
            assert!(!yasvara_hw_gpu_ahb_zerocopy_supported(&gpu));
            assert!(!yasvara_hw_gpu_has_qcom_tile_ops(core::ptr::null()));
            assert!(!yasvara_hw_gpu_ahb_zerocopy_supported(core::ptr::null()));

            let ext1 = b"VK_QCOM_tile_properties\0".as_ptr().cast::<c_char>();
            let ext2 = b"VK_ANDROID_external_memory_android_hardware_buffer\0"
                .as_ptr()
                .cast::<c_char>();
            let exts = [ext1, core::ptr::null(), ext2];

            yasvara_hw_gpu_probe_vk_ext(exts.as_ptr(), exts.len(), &mut gpu);
            assert_eq!(gpu.vendor, GpuVendor::Qualcomm);
            assert!(yasvara_hw_gpu_has_qcom_tile_ops(&gpu));
            assert!(yasvara_hw_gpu_ahb_zerocopy_supported(&gpu));
            assert!(!gpu.portable_fallback);
        }
    }
}
