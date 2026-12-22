// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#ifndef YASVARA_DISPLAY_VENDOR_RS_H_
#define YASVARA_DISPLAY_VENDOR_RS_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// ---------------------------------------------------------------------------
// Onyx (SM8735 / Poco F7) Display Vendor ABI Constants
// ---------------------------------------------------------------------------
#define YAS_DV_SOC_SM8735 0x8735u
#define YAS_DV_MAX_DISPLAYS 4u
#define YAS_DV_MAX_LUT_POINTS 256u
#define YAS_DV_MAX_QOS_BW_MBPS 102400u      // 100 GB/s hard sanity ceiling
#define YAS_DV_MAX_QOS_PERF_LEVEL 15u
#define YAS_DV_CCT_MIN_K 1000.0f
#define YAS_DV_CCT_MAX_K 15000.0f
#define YAS_DV_CCT_DEFAULT_K 6500.0f
#define YAS_DV_QDCM_HEADER_MAGIC 0x4D434451u  // 'QDCM' little-endian
#define YAS_DV_QDCM_MAX_PAYLOAD_BYTES 262144u // 256 KiB
#define YAS_DV_VNDAPI_HEADER_MAGIC 0x56445359u // 'YSDV' little-endian
#define YAS_DV_COUNTER_SLOTS 32u
#define YAS_DV_LOG_ENTRY_BYTES 64u
#define YAS_DV_LOG_RING_CAP 32u             // Must remain a power of two

// ---------------------------------------------------------------------------
// Status Codes
// ---------------------------------------------------------------------------
#define YAS_DV_OK 0
#define YAS_DV_ERR_NULL (-1)
#define YAS_DV_ERR_BAD_SIZE (-2)
#define YAS_DV_ERR_BAD_VALUE (-3)
#define YAS_DV_ERR_BAD_RANGE (-4)
#define YAS_DV_ERR_BAD_ID (-5)
#define YAS_DV_ERR_BAD_MAGIC (-6)
#define YAS_DV_ERR_BAD_VERSION (-7)
#define YAS_DV_ERR_OVERFLOW (-8)
#define YAS_DV_ERR_UNSUPPORTED (-9)
#define YAS_DV_ERR_NON_MONOTONIC (-10)
#define YAS_DV_ERR_RING_FULL (-11)
#define YAS_DV_ERR_RING_EMPTY (-12)
#define YAS_DV_ERR_NON_FINITE (-13)

// ---------------------------------------------------------------------------
// Display / Panel Feature Bitmasks (`libdisplayskuutils`)
// ---------------------------------------------------------------------------
#define YAS_DV_FEAT_NONE 0u
#define YAS_DV_FEAT_VRR_120HZ (1u << 0)
#define YAS_DV_FEAT_LTPO (1u << 1)
#define YAS_DV_FEAT_HDR10_PLUS (1u << 2)
#define YAS_DV_FEAT_DOLBY_VISION (1u << 3)
#define YAS_DV_FEAT_DC_DIMMING (1u << 4)
#define YAS_DV_FEAT_PWM_DIMMING (1u << 5)
#define YAS_DV_FEAT_HBM (1u << 6)
#define YAS_DV_FEAT_AOD (1u << 7)
#define YAS_DV_FEAT_CABC (1u << 8)
#define YAS_DV_FEAT_COLOR_TEMP (1u << 9)
#define YAS_DV_FEAT_QDCM (1u << 10)
#define YAS_DV_FEAT_WCG (1u << 11)
#define YAS_DV_FEAT_VALID_MASK ((1u << 12) - 1u)

// ---------------------------------------------------------------------------
// QoS Result Flags (`libdisplayqos`)
// ---------------------------------------------------------------------------
#define YAS_DV_QOS_FLAG_NONE 0u
#define YAS_DV_QOS_FLAG_CLAMPED_MIN (1u << 0)
#define YAS_DV_QOS_FLAG_CLAMPED_MAX (1u << 1)
#define YAS_DV_QOS_FLAG_SATURATED (1u << 2)

// ---------------------------------------------------------------------------
// C-ABI POD Structs
// ---------------------------------------------------------------------------
typedef struct YasDvQosInput {
    uint32_t width;
    uint32_t height;
    uint32_t fps;
    uint32_t bpp_x100;
    uint32_t overhead_pct;
    uint32_t active_layers;
    uint32_t min_bw_mbps;
    uint32_t max_bw_mbps;
    uint32_t max_perf_level;
} YasDvQosInput;

typedef struct YasDvQosResult {
    uint64_t est_bw_mbps;
    uint32_t clamped_bw_mbps;
    uint32_t perf_level;
    uint32_t tier;
    uint32_t flags;
} YasDvQosResult;

typedef struct YasDvSkuInfo {
    uint32_t soc_id;
    uint32_t sku_id;
    uint32_t panel_id;
    uint32_t max_refresh_hz;
    uint32_t min_refresh_hz;
    uint32_t raw_feature_mask;
    uint32_t decoded_features;
    uint8_t valid;
    uint8_t reserved[3];
} YasDvSkuInfo;

typedef struct YasDvVndApiHeader {
    uint32_t magic;
    uint32_t version;
    uint32_t display_id;
    uint32_t opcode;
    uint32_t payload_len;
    uint32_t flags;
} YasDvVndApiHeader;

typedef struct YasDvLutPoint {
    float x;
    float y;
} YasDvLutPoint;

typedef struct YasDvColorRgb {
    float r;
    float g;
    float b;
} YasDvColorRgb;

typedef struct YasDvMat3x3 {
    float m[9];
} YasDvMat3x3;

typedef struct YasDvColorState {
    float cct_k;
    float strength;
    uint32_t gamut_id;
    uint32_t mode_id;
    uint8_t enabled;
    uint8_t reserved[3];
} YasDvColorState;

typedef struct YasDvQdcmHeader {
    uint32_t magic;
    uint32_t version;
    uint32_t display_id;
    uint32_t mode_id;
    uint32_t payload_len;
    uint32_t flags;
    uint32_t checksum;
} YasDvQdcmHeader;

typedef struct YasDvCounterBank {
    uint64_t slots[YAS_DV_COUNTER_SLOTS];
} YasDvCounterBank;

typedef struct YasDvLogEntry {
    uint64_t timestamp_ns;
    uint32_t tag_id;
    uint16_t level;
    uint16_t len;
    uint8_t data[YAS_DV_LOG_ENTRY_BYTES];
} YasDvLogEntry;

typedef struct YasDvLogRing {
    uint32_t write_idx;
    uint32_t read_idx;
    uint32_t dropped;
    uint32_t reserved;
    YasDvLogEntry entries[YAS_DV_LOG_RING_CAP];
} YasDvLogRing;

int32_t yas_dv_qos_compute_and_clamp(const YasDvQosInput *input, YasDvQosResult *out_result);
uint32_t yas_dv_qos_clamp_perf_level(uint32_t bw_mbps,
                                     uint32_t min_bw_mbps,
                                     uint32_t max_bw_mbps,
                                     uint32_t max_perf_level);

int32_t yas_dv_sku_decode_features(uint32_t soc_id,
                                   uint32_t sku_id,
                                   uint32_t panel_id,
                                   uint32_t raw_feature_mask,
                                   uint32_t max_refresh_hz,
                                   uint32_t min_refresh_hz,
                                   YasDvSkuInfo *out_info);
bool yas_dv_sku_is_feature_enabled(const YasDvSkuInfo *info, uint32_t feature_bit);

int32_t yas_dv_vndapi_validate_header(const YasDvVndApiHeader *hdr,
                                      uint32_t expected_version,
                                      uint32_t max_opcode,
                                      uint32_t max_payload_len);

int32_t yas_dv_lut_validate_monotonic(const YasDvLutPoint *points, size_t count);
int32_t yas_dv_lut_interp_f32(const YasDvLutPoint *points,
                              size_t count,
                              float x,
                              float fallback_y,
                              float *out_y);

float yas_dv_cct_clamp_f32(float cct_k, float min_k, float max_k);
int32_t yas_dv_cct_to_rgb_gains(float cct_k, float strength, YasDvColorRgb *out_gains);

void yas_dv_mat3_identity(YasDvMat3x3 *out_mat);
int32_t yas_dv_mat3_sanitize_and_clamp(const YasDvMat3x3 *in_mat,
                                       float min_coeff,
                                       float max_coeff,
                                       YasDvMat3x3 *out_mat);
int32_t yas_dv_mat3_mul(const YasDvMat3x3 *lhs,
                        const YasDvMat3x3 *rhs,
                        float min_coeff,
                        float max_coeff,
                        YasDvMat3x3 *out_mat);
int32_t yas_dv_mat3_apply_rgb(const YasDvMat3x3 *mat,
                              const YasDvColorRgb *in_rgb,
                              float min_val,
                              float max_val,
                              YasDvColorRgb *out_rgb);

uint32_t yas_dv_qdcm_fnv1a_u32(const uint8_t *data, size_t len);
int32_t yas_dv_qdcm_validate_header(const YasDvQdcmHeader *hdr,
                                    uint32_t expected_version,
                                    uint32_t max_mode_id,
                                    const uint8_t *payload,
                                    size_t payload_len,
                                    bool verify_checksum);
int32_t yas_dv_qdcm_validate_mode_id(uint32_t display_id, uint32_t mode_id, uint32_t max_mode_id);

float yas_dv_colormgr_clamp_strength(float strength);
int32_t yas_dv_colormgr_validate_state(const YasDvColorState *in_state,
                                       uint32_t max_gamut_id,
                                       uint32_t max_mode_id,
                                       YasDvColorState *out_sanitized);

int32_t yas_dv_counter_init(YasDvCounterBank *bank);
int32_t yas_dv_counter_add(YasDvCounterBank *bank, size_t slot, uint64_t delta, uint64_t *out_prev);
int32_t yas_dv_counter_inc(YasDvCounterBank *bank, size_t slot, uint64_t *out_prev);
int32_t yas_dv_counter_load(const YasDvCounterBank *bank, size_t slot, uint64_t *out_val);
int32_t yas_dv_counter_swap_zero(YasDvCounterBank *bank, size_t slot, uint64_t *out_prev);

int32_t yas_dv_log_ring_init(YasDvLogRing *ring);
int32_t yas_dv_log_ring_push(YasDvLogRing *ring,
                             uint64_t timestamp_ns,
                             uint32_t tag_id,
                             uint16_t level,
                             const uint8_t *data,
                             size_t data_len);
int32_t yas_dv_log_ring_pop(YasDvLogRing *ring, YasDvLogEntry *out_entry);
uint32_t yas_dv_log_ring_dropped(const YasDvLogRing *ring);
uint32_t yas_dv_log_ring_len(const YasDvLogRing *ring);

// ---------------------------------------------------------------------------
// NEON128 + HW CRC32C Kernels (QDCM, BrightnessAware, Dimming, BrightnessAlgo)
// ---------------------------------------------------------------------------
uint32_t yas_dv_crc32c(const uint8_t *data, size_t len, uint32_t seed);

// QDCM 3x3 double-precision PCC kernels (NEON128 float64x2_t)
int32_t yas_dv_qdcm_load_color_transform_f32_to_f64(const float *in_4x4,
                                                    double *out_coeffs_34);
int32_t yas_dv_qdcm_pcc3x3_mul_f64(const double *a_9,
                                   const double *b_9,
                                   double *out_9);
int32_t yas_dv_qdcm_pcc3x3_scale_f64(double *coeffs_9, double factor);

// BrightnessAware 17x17x17 3D LUT & CSV NEON128 kernels
int32_t yas_dv_ba_fill_sampling_grid(const uint32_t *grid_17,
                                     uint32_t *out_entries_u32);
int32_t yas_dv_ba_clamp_validate_lut_u32(uint32_t *words,
                                         size_t word_count,
                                         uint32_t max_val);
void yas_dv_ba_copy_lut_bytes(uint8_t *dst, const uint8_t *src, size_t len);
size_t yas_dv_ba_parse_csv_u32(const uint8_t *buf,
                               size_t len,
                               uint32_t *out_vals,
                               size_t max_vals);

// Digital Dimming & BrightnessAlgo NEON128 kernels
int32_t yas_dv_dimming_scale_round_f32_to_u32(const float *in_vals,
                                              uint32_t *out_vals,
                                              size_t n,
                                              float gain,
                                              uint32_t max_val);
int32_t yas_dv_dimming_scale_u16_q15(const uint16_t *in_pwm,
                                     uint16_t *out_pwm,
                                     size_t n,
                                     uint16_t gain_q15,
                                     uint16_t max_pwm);
int32_t yas_dv_lut_interp_batch_f32(const YasDvLutPoint *points,
                                    size_t point_count,
                                    const float *in_x,
                                    float *out_y,
                                    size_t n,
                                    float fallback_y);
int32_t yas_dv_bl_remap_linear_f32(const float *x_table,
                                   const int32_t *y_table,
                                   size_t count,
                                   float target_x,
                                   int32_t max_out);

#ifdef __cplusplus
}
#endif

#endif  // YASVARA_DISPLAY_VENDOR_RS_H_
