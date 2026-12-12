#pragma once

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define YAS_SDM_MAX_LAYERS 32
#define YAS_SDM_MAX_ROIS   4

// Per-layer flags
#define YAS_LFLAG_SKIP                 (1u << 0)
#define YAS_LFLAG_UPDATING             (1u << 1)
#define YAS_LFLAG_SOLID_FILL           (1u << 2)
#define YAS_LFLAG_CURSOR               (1u << 3)
#define YAS_LFLAG_SINGLE_BUFFER        (1u << 4)
#define YAS_LFLAG_COLOR_TRANSFORM      (1u << 5)
#define YAS_LFLAG_IS_GAME              (1u << 6)
#define YAS_LFLAG_SDE_PREFERRED        (1u << 7)
#define YAS_LFLAG_IS_DEMURA            (1u << 8)
#define YAS_LFLAG_IS_ABC               (1u << 9)
#define YAS_LFLAG_COMPATIBLE           (1u << 10)
#define YAS_LFLAG_IS_NOISE             (1u << 11)
#define YAS_LFLAG_IS_CWB               (1u << 12)
#define YAS_LFLAG_FRONT_BUFFER         (1u << 13)
#define YAS_LFLAG_SECURE               (1u << 14)
#define YAS_LFLAG_HDR                  (1u << 15)
#define YAS_LFLAG_YUV                  (1u << 16)
#define YAS_LFLAG_MASK_LAYER           (1u << 17)
#define YAS_LFLAG_RC_HANDLED           (1u << 18)
#define YAS_LFLAG_UNSUPPORTED_PRECHECK (1u << 19)
#define YAS_LFLAG_FOD_PRESSED          (1u << 20)
#define YAS_LFLAG_HAS_ALPHA_CHANNEL    (1u << 21)
#define YAS_LFLAG_VALID_FD             (1u << 22)
#define YAS_LFLAG_SECURE_CAMERA        (1u << 23)

// Stack flags
#define YAS_SFLAG_GEOMETRY_CHANGED     (1u << 0)
#define YAS_SFLAG_NEEDS_VALIDATE       (1u << 1)
#define YAS_SFLAG_HDR_PRESENT          (1u << 2)
#define YAS_SFLAG_CWB_PRESENT          (1u << 3)
#define YAS_SFLAG_STITCH_PRESENT       (1u << 4)
#define YAS_SFLAG_DEMURA_PRESENT       (1u << 5)
#define YAS_SFLAG_SECURE_PRESENT       (1u << 6)
#define YAS_SFLAG_VALIDATE_ONLY        (1u << 7)
#define YAS_SFLAG_CLIENT_INCOMPATIBLE  (1u << 8)
#define YAS_SFLAG_FBT_VALID            (1u << 9)
#define YAS_SFLAG_ATTRIBUTES_CHANGED   (1u << 10)
#define YAS_SFLAG_SKIP_PRESENT         (1u << 11)
#define YAS_SFLAG_ANIMATING            (1u << 12)
#define YAS_SFLAG_ADVANCE_FB_PRESENT   (1u << 13)
#define YAS_SFLAG_SINGLE_BUF_PRESENT   (1u << 14)
#define YAS_SFLAG_SOLID_FILL_ENABLED   (1u << 15)
#define YAS_SFLAG_TONEMAPPER_ACTIVE    (1u << 16)
#define YAS_SFLAG_FBT_NEEDS_VALIDATE   (1u << 17)
#define YAS_SFLAG_FBT_CONTENT_META     (1u << 18)
#define YAS_SFLAG_ALLOW_SKIP_VALIDATE  (1u << 19)
#define YAS_SFLAG_CACHED_FB_READY      (1u << 20)

typedef struct YasRect {
  float left;
  float top;
  float right;
  float bottom;
} YasRect;

typedef struct YasPuConfig {
  uint32_t mixer_w;
  uint32_t mixer_h;
  uint32_t panel_w;
  uint32_t panel_h;
  uint32_t fb_w;
  uint32_t fb_h;
  uint32_t split_left;
  uint32_t min_roi_w;
  uint32_t min_roi_h;
  uint32_t left_align;
  uint32_t width_align;
  uint32_t top_align;
  uint32_t height_align;
  uint32_t max_roi_count;
  uint8_t is_src_split;
  uint8_t is_device_split;
  uint8_t is_video_mode;
  uint8_t partial_update_supported;
  uint8_t needs_roi_merge;
  uint8_t flip_h;
  uint8_t flip_v;
  uint8_t _pad;
} YasPuConfig;

typedef struct YasPuLayerIn {
  YasRect dst_rect;
  YasRect dirty_union;
  uint32_t flags;
  uint8_t has_dirty_rect;
  uint8_t updating;
  uint8_t skip;
  uint8_t is_cursor;
} YasPuLayerIn;

typedef struct YasPuFrameIn {
  uint8_t enable;
  uint8_t geometry_changed;
  uint8_t hdr_present;
  uint8_t cwb_present;
  uint8_t needs_full_roi;
  uint8_t _pad[3];
  uint32_t app_layer_count;
  YasPuLayerIn layers[YAS_SDM_MAX_LAYERS];
} YasPuFrameIn;

typedef struct YasPuOut {
  int32_t error;
  uint8_t roi_split;
  uint8_t left_count;
  uint8_t right_count;
  uint8_t is_full_frame;
  YasRect left_rois[YAS_SDM_MAX_ROIS];
  YasRect right_rois[YAS_SDM_MAX_ROIS];
} YasPuOut;

typedef struct YasStrategyConfig {
  int32_t display_id;
  int32_t display_type;
  uint32_t mixer_w;
  uint32_t mixer_h;
  uint32_t fb_w;
  uint32_t fb_h;
  uint32_t max_blending_stages;
  uint8_t is_video_mode;
  uint8_t is_primary;
  uint8_t idle_fallback_policy;
  uint8_t idle_min_layers;
  uint8_t panel_flip_h;
  uint8_t panel_flip_v;
  uint8_t _pad[2];
} YasStrategyConfig;

typedef struct YasLayerIn {
  uint64_t layer_id;
  YasRect src_rect;
  YasRect dst_rect;
  uint32_t flags;
  int32_t blending;
  uint16_t plane_alpha;
  uint16_t transform_bits;
  uint32_t solid_fill_color;
  uint32_t geometry_changes;
  uint32_t update_mask;
  int32_t initial_comp;
  uint32_t frame_rate;
  uint64_t buffer_id;
  uint64_t handle_id;
  uint32_t format;
  uint32_t buf_w;
  uint32_t buf_h;
  uint32_t _pad_l;
} YasLayerIn;

typedef struct YasStrategyFrameIn {
  uint32_t app_layer_count;
  int32_t gpu_target_index;
  uint32_t max_layers;
  uint32_t stack_flags;
  uint64_t fbt_sig;
  uint8_t safe_mode;
  uint8_t idle_timeout;
  uint8_t gpu_fallback_mode;
  uint8_t tonemapping_query_mandatory;
  uint8_t contention_count;
  uint8_t contention_len;
  uint8_t _pad[2];
  uint8_t contention_list[YAS_SDM_MAX_LAYERS];
  YasLayerIn layers[YAS_SDM_MAX_LAYERS];
} YasStrategyFrameIn;

typedef struct YasStrategyPlanOut {
  int32_t error;
  uint8_t strategy_kind;
  uint8_t has_gpu_layers;
  uint8_t hw_count;
  uint8_t fbt_hw_pos;
  YasRect fb_crop_rect;
  int32_t layer_comp[YAS_SDM_MAX_LAYERS];
  int32_t hw_indices[YAS_SDM_MAX_LAYERS];
} YasStrategyPlanOut;

typedef struct YasStrategyStats {
  uint64_t frames_total;
  uint64_t skip_validate_hits;
  uint64_t sde_only_frames;
  uint64_t mixed_frames;
  uint64_t safe_mode_frames;
  uint64_t gpu_only_frames;
  uint64_t idle_suppressed;
  uint64_t occluded_layers_culled;
  uint64_t retry_attempts;
  uint64_t cached_fbt_hits;
} YasStrategyStats;

int32_t yas_sdm_pu_create(const YasPuConfig *cfg);
void yas_sdm_pu_destroy(int32_t handle);
void yas_sdm_pu_reconfigure(int32_t handle, const YasPuConfig *cfg);
void yas_sdm_pu_start(int32_t handle, uint8_t enable);
int32_t yas_sdm_pu_generate_roi(int32_t handle, const YasPuFrameIn *input, YasPuOut *out);

int32_t yas_sdm_strategy_create(const YasStrategyConfig *cfg);
void yas_sdm_strategy_destroy(int32_t handle);
void yas_sdm_strategy_reconfigure(int32_t handle, const YasStrategyConfig *cfg);
int32_t yas_sdm_strategy_start(int32_t handle, const YasStrategyFrameIn *frame, uint32_t *max_attempts);
int32_t yas_sdm_strategy_next(int32_t handle, const YasStrategyFrameIn *frame, YasStrategyPlanOut *out);
int32_t yas_sdm_strategy_stop(int32_t handle, const YasStrategyFrameIn *frame, uint8_t *cached_fbt_out);
void yas_sdm_strategy_purge(int32_t handle);
void yas_sdm_strategy_reset(int32_t handle, uint32_t *max_attempts);
int32_t yas_sdm_strategy_set_comp_state(int32_t handle, int32_t comp_type, uint8_t enable);
void yas_sdm_strategy_set_idle_timeout(int32_t handle, uint32_t active_ms, uint32_t inactive_ms);
void yas_sdm_strategy_get_stats(int32_t handle, YasStrategyStats *out);

// Precheck C ABI (stateless single-call-per-frame)
typedef struct YasFmtMask {
  uint64_t banks[4];
} YasFmtMask;

typedef struct YasHwCoreCaps {
  uint32_t core_id;
  uint32_t num_vig_pipe;
  uint32_t num_dma_pipe;
  uint32_t num_rgb_pipe;
  uint32_t num_blending_stages;
  uint32_t max_scale_up;
  uint32_t max_scale_down;
  uint32_t max_pipe_width;
  uint32_t max_pipe_width_dma;
  uint32_t max_scaler_pipe_width;
  uint32_t max_mixer_width;
  uint32_t max_rotation_pipe_width;
  float inrot_max_downscale;
  uint8_t is_src_split;
  uint8_t has_qseed3;
  uint8_t has_decimation;
  uint8_t has_inline_rot;
  uint8_t has_rotator;
  uint8_t has_multirect;
  uint8_t has_hdr;
  uint8_t qseed3_version;
  YasFmtMask vig_fmts;
  YasFmtMask dma_fmts;
  YasFmtMask rgb_fmts;
  YasFmtMask inrot_fmts;
  YasFmtMask rot_fmts;
} YasHwCoreCaps;

typedef struct YasDispCaps {
  uint32_t mixer_w;
  uint32_t mixer_h;
  uint32_t fb_w;
  uint32_t fb_h;
  uint32_t max_mixer_stages;
  uint8_t is_video_mode;
  uint8_t is_primary;
  uint8_t _pad[2];
} YasDispCaps;

typedef struct YasPrecheckLayerIn {
  YasRect src_rect;
  YasRect dst_rect;
  uint32_t format;
  uint32_t flags;
  uint32_t solid_fill_color;
  uint32_t buf_w;
  uint32_t buf_h;
  uint16_t transform_bits;
  uint16_t plane_alpha;
} YasPrecheckLayerIn;

typedef struct YasPrecheckIn {
  uint32_t app_layer_count;
  uint32_t _pad;
  YasPrecheckLayerIn layers[YAS_SDM_MAX_LAYERS];
} YasPrecheckIn;

typedef struct YasPrecheckOut {
  uint32_t unsupported_mask;
  uint8_t contention_count;
  uint8_t contention_len;
  uint8_t _pad[2];
  uint8_t contention_list[YAS_SDM_MAX_LAYERS];
} YasPrecheckOut;

void yas_sdm_precheck_run(const YasHwCoreCaps *hw, const YasDispCaps *disp,
                          const YasPrecheckIn *input, YasPrecheckOut *out);

// ResourceAlloc / PipeAlloc / QoS C ABI (Module 2b)
#define YAS_SDM_MAX_HW_PIPES  16
#define YAS_SDM_MAX_HW_LAYERS 16

typedef struct YasHwPipeCap {
  uint32_t pipe_id;
  int32_t pipe_idx;
  uint8_t pipe_type;
  uint8_t sub_block_type;
  uint8_t is_virtual;
  uint8_t block_sec_ui;
} YasHwPipeCap;

typedef struct YasPipeTable {
  uint32_t count;
  uint32_t _pad;
  YasHwPipeCap pipes[YAS_SDM_MAX_HW_PIPES];
} YasPipeTable;

typedef struct YasQosData {
  uint8_t valid;
  uint8_t _pad[3];
  uint32_t clock_hz;
  uint32_t rot_clock_hz;
  uint32_t ubwc_clock_hz;
  uint64_t core_ab_bps;
  uint64_t core_ib_bps;
  uint64_t llcc_ab_bps;
  uint64_t llcc_ib_bps;
  uint64_t dram_ab_bps;
  uint64_t dram_ib_bps;
  uint64_t rot_prefill_bw_bps;
} YasQosData;

typedef struct YasResLayerIn {
  YasRect src_rect;
  YasRect dst_rect;
  uint32_t format;
  uint32_t solid_fill_color;
  uint32_t flags;
  int32_t blending;
  uint16_t plane_alpha;
  uint16_t transform_bits;
  uint8_t bpp_x2;
  uint8_t is_ubwc;
  uint8_t is_fbt;
  uint8_t _pad;
  uint32_t buf_w;
  uint32_t buf_h;
} YasResLayerIn;

typedef struct YasResPrepareIn {
  uint32_t hw_layer_count;
  uint32_t mixer_w;
  uint32_t mixer_h;
  uint32_t fps;
  uint32_t v_total;
  uint32_t h_total;
  uint32_t max_sde_clk;
  uint32_t ib_fudge_x100;
  YasQosData default_qos;
  YasResLayerIn layers[YAS_SDM_MAX_HW_LAYERS];
} YasResPrepareIn;

#define YAS_QSEED3_MAX_PLANES 4

#define YAS_QSEED3_VER_AUTO 0u
#define YAS_QSEED3_VER_V2 1u
#define YAS_QSEED3_VER_V3 2u
#define YAS_QSEED3_VER_V4 3u
#define YAS_QSEED3_VER_V3LITE_V4 4u
#define YAS_QSEED3_VER_V3LITE_V5 5u
#define YAS_QSEED3_VER_V3LITE_V7 6u
#define YAS_QSEED3_VER_V3LITE_V8 7u
#define YAS_QSEED3_VER_V3LITE_V9 8u
#define YAS_QSEED3_VER_V3LITE_V10 9u

typedef struct YasQseed3ConfigIn {
  uint32_t roi_x;
  uint32_t roi_y;
  uint32_t roi_w;
  uint32_t roi_h;
  uint32_t buf_w;
  uint32_t buf_h;
  float span_x;
  float span_y;
  float frac_left;
  float frac_top;
  uint32_t dst_w;
  uint32_t dst_h;
  uint8_t h_decimation;
  uint8_t v_decimation;
  uint8_t qseed3_version;
  uint8_t is_yuv420;
  uint8_t use_4tap_separable;
  uint8_t _pad[3];
} YasQseed3ConfigIn;

typedef struct YasScalePlaneOut {
  int32_t init_phase_x;
  int32_t phase_step_x;
  int32_t init_phase_y;
  int32_t phase_step_y;
  uint32_t preload_x;
  uint32_t preload_y;
  uint32_t src_width;
  uint32_t src_height;
  int32_t left_ext;
  int32_t top_ext;
  int32_t left_ftch;
  int32_t right_ftch;
  int32_t top_ftch;
  int32_t btm_ftch;
  int32_t left_rpt;
  int32_t top_rpt;
  int32_t right_rpt;
  int32_t btm_rpt;
} YasScalePlaneOut;

typedef struct YasScaleOut {
  uint8_t enable_scale;
  uint8_t enable_dir;
  uint8_t y_rgb_filter;
  uint8_t uv_filter;
  uint8_t alpha_filter;
  uint8_t blend_cfg;
  uint8_t _pad[2];
  uint32_t dst_width;
  uint32_t dst_height;
  YasScalePlaneOut planes[YAS_QSEED3_MAX_PLANES];
} YasScaleOut;

typedef struct YasResPipeOut {
  uint32_t pipe_id;
  int32_t pipe_idx;
  uint8_t sub_block_type;
  uint8_t use_solidfill;
  uint8_t valid;
  uint8_t use_inline_rot;
  uint32_t z_order;
  uint32_t flags;
  YasRect src_roi;
  YasRect dst_roi;
  uint32_t solid_fill_color;
  uint8_t has_right_pipe;
  uint8_t right_sub_block_type;
  uint8_t scale_valid;
  uint8_t right_scale_valid;
  uint32_t right_pipe_id;
  int32_t right_pipe_idx;
  YasRect right_src_roi;
  YasRect right_dst_roi;
  YasScaleOut scale;
  YasScaleOut right_scale;
} YasResPipeOut;

typedef struct YasResPrepareOut {
  int32_t error;
  uint8_t count;
  uint8_t _pad[3];
  YasResPipeOut pipes[YAS_SDM_MAX_HW_LAYERS];
  YasQosData qos;
} YasResPrepareOut;

int32_t yas_sdm_resource_prepare(const YasHwCoreCaps *hw, const YasPipeTable *pipe_table,
                                 const YasResPrepareIn *input, YasResPrepareOut *out);

int32_t yas_sdm_validate_scaling(const YasHwCoreCaps *hw, float src_w, float src_h,
                                 float dst_w, float dst_h, uint8_t rotate90,
                                 uint8_t is_ubwc, uint8_t use_rotator_downscale);

float yas_sdm_compression_ratio(uint32_t fmt, uint8_t is_solid_ubwc,
                                uint8_t is_rotator_dst, uint8_t is_ubwc_v4);

int32_t yas_sdm_compute_default_qos(uint32_t panel_w, uint32_t panel_h, uint32_t fps,
                                    uint32_t v_total, uint32_t h_total, uint32_t max_sde_clk,
                                    uint32_t ib_fudge_x100, YasQosData *out);

uint8_t yas_sdm_is_rotator_format(const YasHwCoreCaps *hw, uint32_t fmt);

// Capabilities C ABI (Phase 1)
uint32_t yas_sdm_default_caps_from_hw(uint8_t has_hdr, uint8_t has_dv);
int32_t yas_sdm_get_capability(uint32_t hw_cap_flags, int32_t capability, uint8_t *support_out);

// QSEED3 & Color Pipeline C ABI (Phase 4)
typedef struct YasColorLayerIn {
  uint64_t layer_id;
  uint32_t src_primaries;
  uint32_t src_transfer;
  uint32_t src_range;
  uint32_t blend_primaries;
  uint32_t blend_transfer;
  float layer_brightness;
  uint8_t is_yuv;
  uint8_t is_high_bit_depth;
  uint8_t is_hdr;
  uint8_t is_solid_fill;
  uint8_t has_color_transform;
  uint8_t has_tonemap_req;
  uint8_t has_hdr_metadata;
  uint8_t _pad;
} YasColorLayerIn;

int32_t yas_sdm_compute_qseed3(float src_w, float src_h, float dst_w, float dst_h,
                               uint8_t is_yuv420, YasScaleOut *out);
uint8_t yas_sdm_classify_color_pipeline(const YasColorLayerIn *layer);

// CWB Manager & WbAllocator C ABI (Phase 3)
typedef struct YasCwbRequest {
  uint64_t req_id;
  uint32_t display_id;
  uint8_t client;
  uint8_t tap_point;
  uint8_t dither_en;
  uint8_t secure;
  uint8_t pu_as_cwb_roi;
  uint8_t _pad[3];
  float roi_left;
  float roi_top;
  float roi_right;
  float roi_bottom;
} YasCwbRequest;

int32_t yas_sdm_cwb_init(const int32_t *wb_ids, uint32_t count);
int32_t yas_sdm_cwb_enqueue(const YasCwbRequest *req);
uint8_t yas_sdm_cwb_has_pending(uint32_t display_id);
uint8_t yas_sdm_cwb_teardown(uint32_t display_id);


#define YAS_QSEED3_SEP_LUT_LEN 132u
#define YAS_HDR10_CURVE_SAMPLES 65u
#define YAS_HDR10_TARGET_SRGB 0u
#define YAS_HDR10_TARGET_P3 1u

typedef struct YasHdr10TonemapOut {
  uint8_t target_gamut;
  uint8_t valid;
  uint8_t _pad[2];
  uint32_t max_cll_nits;
  uint32_t panel_peak_nits;
  int32_t csc_q3_12[9];
  uint16_t tone_lut_u12[YAS_HDR10_CURVE_SAMPLES];
  uint16_t _pad_tail;
} YasHdr10TonemapOut;

int32_t yas_sdm_compute_qseed3_ex(float src_w, float src_h, float dst_w, float dst_h,
                                  uint8_t is_yuv420, uint8_t use_4tap_separable, YasScaleOut *out);
int32_t yas_sdm_compute_qseed3_spec0(const YasQseed3ConfigIn *cfg, YasScaleOut *out);
int32_t yas_sdm_compute_qseed3_dual_pipe(const YasQseed3ConfigIn *cfg, uint32_t split_dst_w,
                                         YasScaleOut *left_out, YasScaleOut *right_out,
                                         uint32_t *left_roi_w_out, uint32_t *right_roi_x_out,
                                         uint32_t *right_roi_w_out);
uint8_t yas_sdm_qseed3_ratio_separation(uint32_t src_dim, uint32_t dst_dim,
                                        uint32_t max_scaler_downscale, uint32_t *post_dec_out);
uint32_t yas_sdm_qseed3_separable_lut_4tap(int16_t *out_lut, uint32_t cap);

typedef struct YasScaleLutOut {
  uint64_t dir_lut;
  uint64_t cir_lut;
  uint64_t sep_lut;
  uint32_t dir_lut_size;
  uint32_t cir_lut_size;
  uint32_t sep_lut_size;
} YasScaleLutOut;

int32_t yas_sdm_qseed3_get_lut_config(uint8_t qseed3_ver, YasScaleLutOut *out);
int32_t yas_sdm_build_hdr10_static_tonemap(uint8_t target_gamut, uint32_t max_cll_nits,
                                           uint32_t panel_peak_nits, YasHdr10TonemapOut *out);

// SdmPropUtils C ABI (Zero-Blob Boot Utils)
typedef struct YasPropUtilsConfig {
  uint32_t max_upscale;
  uint32_t max_downscale;
  uint32_t max_pipe_width;
  uint32_t max_pipe_width_dma;
  uint32_t max_mixer_width;
  uint8_t secondary_max_fetch_layers;
  uint8_t disable_decimation;
  uint8_t disable_rotator_downscale;
  uint8_t allow_tonemap_native;
  uint8_t has_inline_rotator;
  uint8_t has_ubwc;
  uint8_t _pad[2];
} YasPropUtilsConfig;

void yas_sdm_prop_utils_init(const YasPropUtilsConfig *cfg);
uint8_t yas_sdm_prop_utils_needs_scaling(uint32_t src_w, uint32_t src_h, uint32_t dst_w,
                                         uint32_t dst_h, uint8_t rot90, uint8_t is_yuv);
uint8_t yas_sdm_prop_utils_validate_dimensions(uint32_t src_w, uint32_t src_h, uint32_t dst_w,
                                               uint32_t dst_h, uint8_t rot90, uint8_t is_rotator);
uint8_t yas_sdm_prop_utils_is_rotation_needed(uint32_t rot_deg);
uint8_t yas_sdm_prop_utils_is_decimation_disabled(void);

int32_t yas_sdm_cwb_register_display(uint32_t display_id, uint8_t display_type);
int32_t yas_sdm_cwb_unregister_display(uint32_t display_id);
void yas_sdm_cwb_set_secure_camera(uint32_t display_id, uint8_t enabled);
int32_t yas_sdm_cwb_dequeue(uint32_t display_id, YasCwbRequest *out_req, int32_t *out_wb_id);
void yas_sdm_cwb_release_wb(int32_t wb_id);
int32_t yas_sdm_cwb_get_wb_attached(uint32_t display_id);

#ifdef __cplusplus
}
#endif
