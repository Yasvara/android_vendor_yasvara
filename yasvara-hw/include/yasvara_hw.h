/*
 * SPDX-FileCopyrightText: The Yasvara Project
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef YASVARA_HW_H_
#define YASVARA_HW_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Runtime ARMv8/ARMv9 ISA capability flags discovered via Linux auxv.
 * Matches Rust `yasvara_hw::caps::CpuCaps` layout (`#[repr(C)]`).
 */
typedef struct yasvara_hw_caps_t {
    bool neon;
    bool crc32;
    bool lse;
    bool dotprod;
    bool fp16;
    bool i8mm;
    bool bf16;
    bool aes;
    bool sha2;
    bool sha3;
    bool pmull;
    bool sve;
    bool sve2;
} yasvara_hw_caps_t;

/**
 * Populates `*out` with runtime CPU ISA capabilities.
 * Safe no-op if `out` is NULL.
 */
void yasvara_hw_detect_caps(yasvara_hw_caps_t *out);

/**
 * Computes hardware-accelerated CRC32 IEEE (0xEDB88320) with PMULL folding and scalar fallback.
 * Pass `seed = 0` for a fresh buffer, or the previous return value to chain.
 */
uint32_t yasvara_hw_crc32(uint32_t seed, const uint8_t *data, size_t len);

/**
 * Computes hardware-accelerated CRC32C (Castagnoli) with PMULL folding and scalar fallback.
 * Pass `seed = 0` for a fresh buffer, or the previous return value to chain.
 */
uint32_t yasvara_hw_crc32c(uint32_t seed, const uint8_t *data, size_t len);

/**
 * Encodes `in[0..in_len]` as lowercase ASCII hex into `out[0..out_cap]`.
 * Returns bytes written (`in_len * 2`), or `-1` on NULL pointer or insufficient `out_cap`.
 */
int32_t yasvara_hw_hex_encode(const uint8_t *in, size_t in_len, uint8_t *out, size_t out_cap);

/**
 * Decodes ASCII hex `in[0..in_len]` into raw bytes in `out[0..out_cap]`.
 * Returns bytes written (`in_len / 2`), or `-1` on invalid hex, odd length, or insufficient `out_cap`.
 */
int32_t yasvara_hw_hex_decode(const uint8_t *in, size_t in_len, uint8_t *out, size_t out_cap);

/**
 * Decodes 3GPP TS 31.102 EF_IMSI BCD bytes into ASCII digits in `out[0..out_cap]`.
 * Returns digits written, or `-1` on malformed EF_IMSI or insufficient `out_cap`.
 */
int32_t yasvara_hw_bcd_imsi(const uint8_t *in, size_t in_len, uint8_t *out, size_t out_cap);

/**
 * Decodes 3GPP TS 31.102 EF_ICCID swapped-nibble BCD (up to 10 bytes) into ASCII digits,
 * stripping trailing `0xF` filler nibbles.
 * Returns digits written, or `-1` on malformed BCD or insufficient `out_cap`.
 */
int32_t yasvara_hw_bcd_iccid(const uint8_t *in, size_t in_len, uint8_t *out, size_t out_cap);

/**
 * Trims leading/trailing ASCII whitespace from `in[0..in_len]` while preserving
 * internal `0x20` spaces (suitable for operator names/labels) and rejecting control
 * characters (`< 0x20`) and `0x7F` DEL / non-ASCII bytes.
 * Copies the trimmed bytes into `out[0..out_cap]` and returns the length, or `-1` on error.
 */
int32_t yasvara_hw_trim_label(const uint8_t *in, size_t in_len, uint8_t *out, size_t out_cap);

/**
 * Trims leading/trailing ASCII whitespace from an identifier (`in[0..in_len]`),
 * rejecting internal spaces, control characters, `0x7F` DEL, and non-ASCII bytes.
 * Copies the trimmed bytes into `out[0..out_cap]` and returns the length, or `-1` on error.
 */
int32_t yasvara_hw_trim_id(const uint8_t *in, size_t in_len, uint8_t *out, size_t out_cap);

/**
 * SoC-agnostic GPU hardware vendor identifier.
 * Matches Rust `yasvara_hw::gpu::GpuVendor` (`#[repr(u32)]`).
 */
typedef enum yasvara_hw_gpu_vendor_t {
    YASVARA_HW_GPU_VENDOR_UNKNOWN = 0,
    YASVARA_HW_GPU_VENDOR_QUALCOMM = 1,
    YASVARA_HW_GPU_VENDOR_ARM = 2,
    YASVARA_HW_GPU_VENDOR_IMAGINATION = 3,
    YASVARA_HW_GPU_VENDOR_NVIDIA = 4,
    YASVARA_HW_GPU_VENDOR_AMD = 5,
    YASVARA_HW_GPU_VENDOR_INTEL = 6,
} yasvara_hw_gpu_vendor_t;

/**
 * Qualcomm Vulkan extension and Android Hardware Buffer support flags.
 * Matches Rust `yasvara_hw::gpu::QcomExtensionFlags` (`#[repr(C)]`).
 */
typedef struct yasvara_hw_qcom_ext_flags_t {
    bool render_pass_transform;
    bool render_pass_store_ops;
    bool render_pass_shader_resolve;
    bool tile_properties;
    bool tile_shading;
    bool tile_memory_heap;
    bool fragment_density_map_offset;
    bool android_external_memory_ahb;
} yasvara_hw_qcom_ext_flags_t;

/**
 * Runtime GPU capability descriptor.
 * Matches Rust `yasvara_hw::gpu::GpuCaps` (`#[repr(C)]`).
 */
typedef struct yasvara_hw_gpu_caps_t {
    yasvara_hw_gpu_vendor_t vendor;
    yasvara_hw_qcom_ext_flags_t qcom_exts;
    bool qcom_tile_ops;
    bool ahb_zerocopy;
    bool portable_fallback;
} yasvara_hw_gpu_caps_t;

/**
 * Probes Vulkan device extension names (`ext_names[0..ext_count]`) and populates `*out`.
 * Safe no-op if `out` is NULL; uses portable fallback defaults if `ext_names` is NULL or `ext_count == 0`.
 */
void yasvara_hw_gpu_probe_vk_ext(const char *const *ext_names,
                                 size_t ext_count,
                                 yasvara_hw_gpu_caps_t *out);

/**
 * Returns `true` if `caps` indicates Qualcomm tile/render-pass optimization support.
 * Returns `false` if `caps` is NULL.
 */
bool yasvara_hw_gpu_has_qcom_tile_ops(const yasvara_hw_gpu_caps_t *caps);

/**
 * Returns `true` if `caps` indicates `AHardwareBuffer` zero-copy import/export support.
 * Returns `false` if `caps` is NULL.
 */
bool yasvara_hw_gpu_ahb_zerocopy_supported(const yasvara_hw_gpu_caps_t *caps);

/**
 * Hardware-accelerated AES-128-CTR in-place XOR (`vaeseq`/`vaesmcq`).
 * Safe no-op if `key`, `iv`, or `data` is NULL or `len == 0`.
 */
void yasvara_hw_aes128_ctr_xor(const uint8_t key[16],
                               const uint8_t iv[16],
                               uint8_t *data,
                               size_t len);

/**
 * Hardware-accelerated FIPS 180-4 SHA-256 oneshot digest (`vsha256*`).
 * Safe no-op if `out32` is NULL or (`data` is NULL and `len > 0`).
 */
void yasvara_hw_sha256(const uint8_t *data, size_t len, uint8_t out32[32]);

#ifdef __cplusplus
}
#endif

#endif  /* YASVARA_HW_H_ */
