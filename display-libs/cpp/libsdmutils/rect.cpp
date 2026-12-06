// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

// Rust-backed `#![no_std]` SDM rect geometry utilities (`libsdmutils.so`).

#include <utils/constants.h>
#include <utils/rect.h>

#include "yasvara_display_rs.h"

#define __CLASS__ "RectUtils"

namespace sdm {

static_assert(sizeof(LayerRect) == sizeof(YasLayerRect), "LayerRect ABI mismatch");
static_assert(offsetof(LayerRect, left) == offsetof(YasLayerRect, left), "left mismatch");
static_assert(offsetof(LayerRect, top) == offsetof(YasLayerRect, top), "top mismatch");
static_assert(offsetof(LayerRect, right) == offsetof(YasLayerRect, right), "right mismatch");
static_assert(offsetof(LayerRect, bottom) == offsetof(YasLayerRect, bottom), "bottom mismatch");

static inline const YasLayerRect *as_yas(const LayerRect &r) {
  return reinterpret_cast<const YasLayerRect *>(&r);
}

static inline YasLayerRect *as_yas_mut(LayerRect *r) {
  return reinterpret_cast<YasLayerRect *>(r);
}

static inline LayerRect from_yas(YasLayerRect r) {
  return LayerRect(r.left, r.top, r.right, r.bottom);
}

bool IsValid(const LayerRect &rect) {
  return yas_rect_is_valid(as_yas(rect));
}

bool IsCongruent(const LayerRect &rect1, const LayerRect &rect2) {
  return yas_rect_is_congruent(as_yas(rect1), as_yas(rect2));
}

void LogI(DebugTag debug_tag, const char *prefix, const LayerRect &roi) {
  DLOGI_IF(debug_tag, "%s: left = %.0f, top = %.0f, right = %.0f, bottom = %.0f",
           prefix, roi.left, roi.top, roi.right, roi.bottom);
}

void Log(DebugTag debug_tag, const char *prefix, const LayerRect &roi) {
  DLOGV_IF(debug_tag, "%s: left = %.0f, top = %.0f, right = %.0f, bottom = %.0f",
           prefix, roi.left, roi.top, roi.right, roi.bottom);
}

void Normalize(const uint32_t &align_x, const uint32_t &align_y, LayerRect *rect) {
  yas_rect_normalize(align_x, align_y, as_yas_mut(rect));
}

LayerRect Intersection(const LayerRect &rect1, const LayerRect &rect2) {
  return from_yas(yas_rect_intersection(as_yas(rect1), as_yas(rect2)));
}

LayerRect Reposition(const LayerRect &rect, const int &x_offset, const int &y_offset) {
  return from_yas(yas_rect_reposition(as_yas(rect), x_offset, y_offset));
}

bool Contains(const LayerRect &rect1, const LayerRect &rect2) {
  return yas_rect_contains(as_yas(rect1), as_yas(rect2));
}

void Subtract(const LayerRect &rect1, const LayerRect &rect2, LayerRect *res) {
  yas_rect_subtract_pair(as_yas(rect1), as_yas(rect2), as_yas_mut(res));
}

LayerRect Subtract(const LayerRect &rect1, const LayerRect &rect2) {
  return from_yas(yas_rect_subtract_single(as_yas(rect1), as_yas(rect2)));
}

LayerRect Union(const LayerRect &rect1, const LayerRect &rect2) {
  return from_yas(yas_rect_union(as_yas(rect1), as_yas(rect2)));
}

void SplitLeftRight(const LayerRect &in_rect, uint32_t split_count, uint32_t align_x,
                    bool flip_horizontal, LayerRect *out_rects) {
  yas_rect_split_lr(as_yas(in_rect), split_count, align_x, flip_horizontal, as_yas_mut(out_rects));
}

void SplitTopBottom(const LayerRect &in_rect, uint32_t split_count, uint32_t align_y,
                    bool flip_horizontal, LayerRect *out_rects) {
  yas_rect_split_tb(as_yas(in_rect), split_count, align_y, flip_horizontal, as_yas_mut(out_rects));
}

void MapRect(const LayerRect &src_domain, const LayerRect &dst_domain, const LayerRect &in_rect,
             LayerRect *out_rect) {
  yas_rect_map(as_yas(src_domain), as_yas(dst_domain), as_yas(in_rect), as_yas_mut(out_rect));
}

void TransformHV(const LayerRect &src_domain, const LayerRect &in_rect,
                 const LayerTransform &transform, LayerRect *out_rect) {
  yas_rect_transform_hv(as_yas(src_domain), as_yas(in_rect), transform.flip_horizontal,
                        transform.flip_vertical, as_yas_mut(out_rect));
}

RectOrientation GetOrientation(const LayerRect &in_rect) {
  return static_cast<RectOrientation>(yas_rect_orientation(as_yas(in_rect)));
}

DisplayError GetCropAndDestination(const LayerRect &crop, const LayerRect &dst,
                                   const bool rotated90, float *crop_width,
                                   float *crop_height, float *dst_width,
                                   float *dst_height) {
  return yas_rect_crop_and_dst(as_yas(crop), as_yas(dst), rotated90, crop_width, crop_height,
                               dst_width, dst_height) == 0
             ? kErrorNone
             : kErrorNotSupported;
}

DisplayError GetScaleFactor(const LayerRect &crop, const LayerRect &dst,
                            bool rotated90, float *scale_x, float *scale_y) {
  return yas_rect_scale_factor(as_yas(crop), as_yas(dst), rotated90, scale_x, scale_y) == 0
             ? kErrorNone
             : kErrorNotSupported;
}

int ComputeTransform(const LayerTransform &transform) {
  return yas_compute_transform(transform.rotation, transform.flip_horizontal,
                               transform.flip_vertical);
}

void SplitFromLeft(float split_factor, const Layer &layer, const float start_index,
                   LayerRect *out_rect) {
  yas_rect_split_from_left(split_factor, as_yas(layer.src_rect), start_index, as_yas_mut(out_rect));
}

void SplitFromRight(float split_factor, const Layer &layer, const float start_index,
                    LayerRect *out_rect) {
  yas_rect_split_from_right(split_factor, as_yas(layer.src_rect), start_index,
                            as_yas_mut(out_rect));
}

void SplitFromTop(float split_factor, const Layer &layer, const float start_index,
                  LayerRect *out_rect) {
  yas_rect_split_from_top(split_factor, as_yas(layer.src_rect), start_index, as_yas_mut(out_rect));
}

void SplitFromBottom(float split_factor, const Layer &layer, const float start_index,
                     LayerRect *out_rect) {
  yas_rect_split_from_bottom(split_factor, as_yas(layer.src_rect), start_index,
                             as_yas_mut(out_rect));
}

}  // namespace sdm
