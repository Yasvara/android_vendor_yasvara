// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0
//
// C/C++ FFI header for `libyasvara_display_color_rs` (`#![no_std]` Rust + AArch64 NEON).

#ifndef YASVARA_DISPLAY_COLOR_RS_H_
#define YASVARA_DISPLAY_COLOR_RS_H_

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define YAS_DC_SOC_SM8735              0x8735u
#define YAS_DC_MAX_DISPLAYS            4u
#define YAS_DC_ABA_MAX_HIST_BINS       4096u
#define YAS_DC_ABA_MAX_BATCH           4096u
#define YAS_DC_DEMURA_MAX_ELEMS        (1u << 22)
#define YAS_DC_QDCM_MAX_LUT1D_ELEMS    4096u
#define YAS_DC_QDCM_MAX_LUT3D_ENTRIES  4913u
#define YAS_DC_PKT_HEADER_MAGIC        0x534D4451u
#define YAS_DC_PKT_MAX_PAYLOAD_BYTES   1048576u
#define YAS_DC_PKT_ALIGN_BYTES         64u

#define YAS_DC_OK                      0
#define YAS_DC_ERR_NULL               -1
#define YAS_DC_ERR_BAD_SIZE           -2
#define YAS_DC_ERR_BAD_VALUE          -3
#define YAS_DC_ERR_BAD_RANGE          -4
#define YAS_DC_ERR_BAD_ID             -5
#define YAS_DC_ERR_BAD_MAGIC          -6
#define YAS_DC_ERR_BAD_VERSION        -7
#define YAS_DC_ERR_OVERFLOW           -8
#define YAS_DC_ERR_UNSUPPORTED        -9
#define YAS_DC_ERR_BAD_CHECKSUM      -10
#define YAS_DC_ERR_BAD_ALIGN         -11
#define YAS_DC_ERR_OVERLAP           -12
#define YAS_DC_ERR_NON_FINITE        -13

typedef struct YasDcMat3x3F64 {
    double m[9];
} YasDcMat3x3F64;

typedef struct YasDcPktHeader {
    uint32_t magic;
    uint32_t version;
    uint32_t cmd_id;
    uint32_t display_id;
    uint32_t payload_len;
    uint32_t flags;
    uint32_t checksum_fnv1a;
    uint32_t reserved;
} YasDcPktHeader;

// 1. ABA Histogram & Smooth Backlight
int32_t yas_dc_aba_hist_sum_u32(const uint32_t* bins, size_t count, uint64_t* out_sum);
int32_t yas_dc_aba_hist_cdf_u64(const uint32_t* bins, size_t count, uint64_t* out_cdf);
int32_t yas_dc_aba_hist_percentile_u32(const uint32_t* bins,
                                       size_t count,
                                       uint32_t permille,
                                       uint32_t* out_bin);
int32_t yas_dc_aba_smooth_bl_step_i32(int32_t current_bl,
                                      int32_t target_bl,
                                      int32_t max_step,
                                      int32_t min_bl,
                                      int32_t max_bl);
int32_t yas_dc_aba_smooth_bl_step_batch_i32(const int32_t* current_bl,
                                            const int32_t* target_bl,
                                            size_t count,
                                            int32_t max_step,
                                            int32_t min_bl,
                                            int32_t max_bl,
                                            int32_t* out_bl);

// 2. Demura Plane Clamp, Unpack & Integrity
int32_t yas_dc_demura_clamp_u16(const uint16_t* src,
                                uint16_t* dst,
                                size_t count,
                                uint16_t min_val,
                                uint16_t max_val);
int32_t yas_dc_demura_unpack_u8_to_u16(const uint8_t* src,
                                       uint16_t* dst,
                                       size_t count,
                                       uint8_t shift_left);
int32_t yas_dc_demura_apply_gain_f32(const float* plane,
                                     const float* gain,
                                     float headroom_ratio,
                                     float min_val,
                                     float max_val,
                                     size_t count,
                                     float* out_plane);
uint32_t yas_dc_demura_fnv1a_u32(const uint8_t* data, size_t len);
uint32_t yas_dc_demura_crc32(const uint8_t* data, size_t len);
int32_t yas_dc_demura_verify_integrity(const uint8_t* data,
                                       size_t len,
                                       uint32_t expected_fnv1a,
                                       uint32_t expected_crc32);

// 3. QDCM 1D/3D LUT & PCC 3x3 Multiply
int32_t yas_dc_qdcm_lut1d_clamp_f32(const float* src,
                                    float* dst,
                                    size_t count,
                                    float min_val,
                                    float max_val,
                                    float fallback_val);
int32_t yas_dc_qdcm_lut1d_interp_f32(const float* lut_a,
                                     const float* lut_b,
                                     float t,
                                     float min_val,
                                     float max_val,
                                     size_t count,
                                     float* out_lut);
int32_t yas_dc_qdcm_lut3d_interp_rgb_f32(const float* lut_a,
                                         const float* lut_b,
                                         float t,
                                         float min_val,
                                         float max_val,
                                         size_t num_entries,
                                         float* out_lut);
int32_t yas_dc_qdcm_pcc_mul3x3_f64(const YasDcMat3x3F64* lhs,
                                   const YasDcMat3x3F64* rhs,
                                   double min_val,
                                   double max_val,
                                   YasDcMat3x3F64* out);

// 4. qdcmss Packet Validation & 64B Aligned Copy/Zero
int32_t yas_dc_pkt_validate_header(const YasDcPktHeader* hdr, const uint8_t* payload);
int32_t yas_dc_pkt_zero_64_aligned(uint8_t* dst, size_t len);
int32_t yas_dc_pkt_copy_64_aligned(uint8_t* dst, const uint8_t* src, size_t len);

#ifdef __cplusplus
}  // extern "C"
#endif

#endif  // YASVARA_DISPLAY_COLOR_RS_H_
