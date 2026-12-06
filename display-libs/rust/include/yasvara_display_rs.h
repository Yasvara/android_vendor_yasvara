// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// ---------------------------------------------------------------------------
// 1. libdisplaydebug — Lock-free HWC function timer ring & MiEvent names
// ---------------------------------------------------------------------------

void yas_hwc_timer_set_enabled(bool enabled);
bool yas_hwc_timer_is_enabled(void);
void yas_hwc_timer_set_power_mode(int32_t mode);
int32_t yas_hwc_timer_get_power_mode(void);
void yas_hwc_timer_set_fps(int32_t display_id, int32_t fps);
// Writes fps & threshold_ns for display_id (defaults: 60 fps, 20_000_000 ns).
void yas_hwc_timer_get_fps_info(int32_t display_id, uint32_t *out_fps, uint64_t *out_threshold_ns);
// Records entry in wait-free 64-slot ring; returns slot token (0xFFFFFFFF if skipped).
uint32_t yas_hwc_timer_record_enter(int32_t display_id, uint32_t fps, const uint8_t *name_ptr,
                                    size_t name_len, int64_t start_ns, uint64_t threshold_ns);
// Updates duration_ns on matching ring slot in O(1) wait-free via slot token.
void yas_hwc_timer_record_exit_slot(uint32_t token, int64_t duration_ns);
// Updates duration_ns on matching ring slot via backward scan (legacy updateFunctionMessage).
void yas_hwc_timer_record_exit(int32_t display_id, const uint8_t *name_ptr, size_t name_len,
                               int64_t duration_ns);
// Formats up to cap bytes of recent ring entries into out_buf; returns bytes written.
size_t yas_hwc_timer_drain_formatted(uint8_t *out_buf, size_t cap);
const char *yas_hwc_event_name(int32_t event_id);

// ---------------------------------------------------------------------------
// 2. libsdmutils — Rect geometry, format LUT, property parsers, SoC classify
// ---------------------------------------------------------------------------

typedef struct YasLayerRect {
  float left;
  float top;
  float right;
  float bottom;
} YasLayerRect;

typedef struct YasFormatTileSize {
  uint32_t tile_width;
  uint32_t tile_height;
  uint32_t uv_tile_width;
  uint32_t uv_tile_height;
} YasFormatTileSize;

bool yas_rect_is_valid(const YasLayerRect *r);
bool yas_rect_is_congruent(const YasLayerRect *a, const YasLayerRect *b);
void yas_rect_normalize(uint32_t align_x, uint32_t align_y, YasLayerRect *r);
YasLayerRect yas_rect_intersection(const YasLayerRect *a, const YasLayerRect *b);
YasLayerRect yas_rect_reposition(const YasLayerRect *r, int32_t x_off, int32_t y_off);
bool yas_rect_contains(const YasLayerRect *outer, const YasLayerRect *inner);
YasLayerRect yas_rect_subtract_single(const YasLayerRect *a, const YasLayerRect *b);
void yas_rect_subtract_pair(const YasLayerRect *a, const YasLayerRect *b, YasLayerRect *out_pair);
YasLayerRect yas_rect_union(const YasLayerRect *a, const YasLayerRect *b);
void yas_rect_split_lr(const YasLayerRect *in_rect, uint32_t split_count, uint32_t align_x,
                       bool flip_h, YasLayerRect *out_rects);
void yas_rect_split_tb(const YasLayerRect *in_rect, uint32_t split_count, uint32_t align_y,
                       bool flip_h, YasLayerRect *out_rects);
void yas_rect_map(const YasLayerRect *src_domain, const YasLayerRect *dst_domain,
                  const YasLayerRect *in_rect, YasLayerRect *out_rect);
void yas_rect_transform_hv(const YasLayerRect *src_domain, const YasLayerRect *in_rect,
                           bool flip_h, bool flip_v, YasLayerRect *out_rect);
// Returns 0=Portrait, 1=Landscape, 2=Unknown
uint32_t yas_rect_orientation(const YasLayerRect *r);
// Returns 0=kErrorNone, 1=invalid
int32_t yas_rect_crop_and_dst(const YasLayerRect *crop, const YasLayerRect *dst, bool rotated90,
                              float *crop_w, float *crop_h, float *dst_w, float *dst_h);
int32_t yas_rect_scale_factor(const YasLayerRect *crop, const YasLayerRect *dst, bool rotated90,
                              float *scale_x, float *scale_y);
int32_t yas_compute_transform(float rotation, bool flip_h, bool flip_v);
void yas_rect_split_from_left(float factor, const YasLayerRect *src, float start,
                              YasLayerRect *out);
void yas_rect_split_from_right(float factor, const YasLayerRect *src, float start,
                               YasLayerRect *out);
void yas_rect_split_from_top(float factor, const YasLayerRect *src, float start,
                             YasLayerRect *out);
void yas_rect_split_from_bottom(float factor, const YasLayerRect *src, float start,
                                YasLayerRect *out);
void yas_adjust_size(int32_t min_size, int32_t bound_start, int32_t bound_end,
                     int32_t *input_start, int32_t *input_end);
float yas_gcd_f32(float a, float b);
float yas_lcm_f32(float a, float b);
uint32_t yas_cwb_requested_mixer_count(const YasLayerRect *cwb_roi, bool is_lm_tap,
                                       uint32_t num_split, uint32_t display_w, uint32_t mixer_w,
                                       bool *roi_block_partial);

// Formats LUT (matching sdm::LayerBufferFormat enum discriminants)
bool yas_fmt_is_ubwc(uint32_t format);
bool yas_fmt_is_10bit(uint32_t format);
bool yas_fmt_is_16bit(uint32_t format);
bool yas_fmt_is_rgb(uint32_t format);
bool yas_fmt_has_alpha(uint32_t format);
// 0=kLinear, 1=kUBWC, 2=kTPTiled
uint32_t yas_fmt_buffer_layout(uint32_t format);
float yas_fmt_bpp(uint32_t format);
int32_t yas_fmt_cwb_alignment(uint32_t format);
// Returns 0 on success, -ENOTSUP (-95) otherwise.
int32_t yas_fmt_tile_size(uint32_t format, YasFormatTileSize *out_size);
const char *yas_fmt_name(uint32_t format);
const char *yas_composition_name(uint32_t composition);

// Zero-alloc property & SoC parsers
bool yas_parse_u32_pair(const uint8_t *buf, size_t len, uint32_t *out_a, uint32_t *out_b);
bool yas_parse_f32_quad(const uint8_t *buf, size_t len, float *a, float *b, float *c, float *d);
bool yas_is_str_true(const uint8_t *buf, size_t len);
bool yas_is_str_false(const uint8_t *buf, size_t len);
const char *yas_classify_soc_id(int32_t soc_id);
bool yas_is_xr_soc_id(int32_t soc_id);
// Formats "merged[fd1, fd2]" into out_buf (returns length, null-terminated).
size_t yas_format_merged_fence(int32_t fd1, int32_t fd2, uint8_t *out_buf, size_t cap);

// ---------------------------------------------------------------------------
// 3. libdrmutils — Fast DRMBuffer -> drm_mode_fb_cmd2 packing
// ---------------------------------------------------------------------------

typedef struct YasDrmFbCmd2 {
  uint32_t fb_id;
  uint32_t width;
  uint32_t height;
  uint32_t pixel_format;
  uint32_t flags;
  uint32_t handles[4];
  uint32_t pitches[4];
  uint32_t offsets[4];
  uint64_t modifier[4];
} YasDrmFbCmd2;

void yas_drm_pack_fb_cmd2(uint32_t width, uint32_t height, uint32_t drm_format,
                          uint64_t drm_format_modifier, uint32_t num_planes, uint32_t gem_handle,
                          const uint32_t stride[4], const uint32_t offset[4],
                          YasDrmFbCmd2 *out_cmd);

// ---------------------------------------------------------------------------
// 4. libhistogram — Saturating 256-bin uint64 histogram accumulation
// ---------------------------------------------------------------------------

void yas_hist_accum_saturating(uint64_t bins[256], const uint32_t data[256], uint64_t delta_ms);
void yas_hist_accum_wrapping(uint64_t bins[256], const uint32_t data[256], uint64_t delta_ms);

#ifdef __cplusplus
}
#endif
