// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! `#![no_std]` branchless LayerRect geometry & SDM math utilities.

#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq)]
pub struct YasLayerRect {
    pub left: f32,
    pub top: f32,
    pub right: f32,
    pub bottom: f32,
}

impl YasLayerRect {
    pub const ZERO: Self = Self {
        left: 0.0,
        top: 0.0,
        right: 0.0,
        bottom: 0.0,
    };

    #[inline(always)]
    pub fn is_valid(&self) -> bool {
        self.bottom > self.top && self.right > self.left
    }
}

#[inline(always)]
fn floor_to_multiple(val: u32, factor: u32) -> u32 {
    if factor == 0 {
        return val;
    }
    val & !(factor.wrapping_sub(1))
}

#[inline(always)]
fn ceil_to_multiple(val: u32, factor: u32) -> u32 {
    if factor == 0 {
        return val;
    }
    val.wrapping_add(factor.wrapping_sub(1)) & !(factor.wrapping_sub(1))
}

#[inline(always)]
fn floor_f64(x: f64) -> f64 {
    let i = x as i64 as f64;
    if x < i {
        i - 1.0
    } else {
        i
    }
}

#[inline(always)]
fn fmod_f32(a: f32, b: f32) -> f32 {
    if b == 0.0 {
        return 0.0;
    }
    let q = (a / b) as i64 as f32;
    a - q * b
}

#[no_mangle]
pub unsafe extern "C" fn yas_rect_is_valid(r: *const YasLayerRect) -> bool {
    if r.is_null() {
        return false;
    }
    (*r).is_valid()
}

#[no_mangle]
pub unsafe extern "C" fn yas_rect_is_congruent(
    a: *const YasLayerRect,
    b: *const YasLayerRect,
) -> bool {
    if a.is_null() || b.is_null() {
        return false;
    }
    let (a, b) = (&*a, &*b);
    a.left == b.left && a.top == b.top && a.right == b.right && a.bottom == b.bottom
}

#[no_mangle]
pub unsafe extern "C" fn yas_rect_normalize(align_x: u32, align_y: u32, r: *mut YasLayerRect) {
    if r.is_null() {
        return;
    }
    let r = &mut *r;
    r.left = ceil_to_multiple((r.left + 0.5) as u32, align_x) as f32;
    r.right = floor_to_multiple((r.right + 0.5) as u32, align_x) as f32;
    r.top = ceil_to_multiple((r.top + 0.5) as u32, align_y) as f32;
    r.bottom = floor_to_multiple((r.bottom + 0.5) as u32, align_y) as f32;
}

#[no_mangle]
pub unsafe extern "C" fn yas_rect_intersection(
    a: *const YasLayerRect,
    b: *const YasLayerRect,
) -> YasLayerRect {
    if a.is_null() || b.is_null() {
        return YasLayerRect::ZERO;
    }
    let (a, b) = (&*a, &*b);
    if !a.is_valid() || !b.is_valid() {
        return YasLayerRect::ZERO;
    }
    let res = YasLayerRect {
        left: if a.left > b.left { a.left } else { b.left },
        top: if a.top > b.top { a.top } else { b.top },
        right: if a.right < b.right { a.right } else { b.right },
        bottom: if a.bottom < b.bottom {
            a.bottom
        } else {
            b.bottom
        },
    };
    if !res.is_valid() {
        YasLayerRect::ZERO
    } else {
        res
    }
}

#[no_mangle]
pub unsafe extern "C" fn yas_rect_reposition(
    r: *const YasLayerRect,
    x_off: i32,
    y_off: i32,
) -> YasLayerRect {
    if r.is_null() {
        return YasLayerRect::ZERO;
    }
    let r = &*r;
    if !r.is_valid() {
        return YasLayerRect::ZERO;
    }
    let dx = x_off as f32;
    let dy = y_off as f32;
    YasLayerRect {
        left: r.left + dx,
        top: r.top + dy,
        right: r.right + dx,
        bottom: r.bottom + dy,
    }
}

#[no_mangle]
pub unsafe extern "C" fn yas_rect_contains(
    outer: *const YasLayerRect,
    inner: *const YasLayerRect,
) -> bool {
    if outer.is_null() || inner.is_null() {
        return false;
    }
    let (o, i) = (&*outer, &*inner);
    if !o.is_valid() || !i.is_valid() {
        return false;
    }
    o.top <= i.top && o.bottom >= i.bottom && o.left <= i.left && o.right >= i.right
}

#[no_mangle]
pub unsafe extern "C" fn yas_rect_subtract_single(
    a: *const YasLayerRect,
    b: *const YasLayerRect,
) -> YasLayerRect {
    if a.is_null() || b.is_null() {
        return YasLayerRect::ZERO;
    }
    let (r1, r2) = (&*a, &*b);
    let mut res = *r1;
    if r1.left == r2.left && r1.right == r2.right {
        if r1.top == r2.top && r2.bottom <= r1.bottom {
            res.top = r2.bottom;
        } else if r1.bottom == r2.bottom && r2.top >= r1.top {
            res.bottom = r2.top;
        }
    } else if r1.top == r2.top && r1.bottom == r2.bottom {
        if r1.left == r2.left && r2.right <= r1.right {
            res.left = r2.right;
        } else if r1.right == r2.right && r2.left >= r1.left {
            res.right = r2.left;
        }
    }
    res
}

#[no_mangle]
pub unsafe extern "C" fn yas_rect_subtract_pair(
    a: *const YasLayerRect,
    b: *const YasLayerRect,
    out_pair: *mut YasLayerRect,
) {
    if a.is_null() || b.is_null() || out_pair.is_null() {
        return;
    }
    let (r1, r2) = (&*a, &*b);
    if !r1.is_valid() || !r2.is_valid() || r1.left != r2.left || r1.right != r2.right {
        return;
    }
    let out = core::slice::from_raw_parts_mut(out_pair, 2);
    out[0].left = r1.left;
    out[0].right = r1.right;
    if r1.top < r2.top {
        out[0].top = r1.top;
        out[0].bottom = r2.top;
    } else {
        out[0].top = r2.top;
        out[0].bottom = r1.top;
    }
    out[1].left = r1.left;
    out[1].right = r1.right;
    if r1.bottom < r2.bottom {
        out[1].top = r1.bottom;
        out[1].bottom = r2.bottom;
    } else {
        out[1].top = r2.bottom;
        out[1].bottom = r1.bottom;
    }
}

#[no_mangle]
pub unsafe extern "C" fn yas_rect_union(
    a: *const YasLayerRect,
    b: *const YasLayerRect,
) -> YasLayerRect {
    if a.is_null() || b.is_null() {
        return YasLayerRect::ZERO;
    }
    let (r1, r2) = (&*a, &*b);
    let v1 = r1.is_valid();
    let v2 = r2.is_valid();
    if !v1 && !v2 {
        return YasLayerRect::ZERO;
    }
    if !v1 {
        return *r2;
    }
    if !v2 {
        return *r1;
    }
    YasLayerRect {
        left: if r1.left < r2.left { r1.left } else { r2.left },
        top: if r1.top < r2.top { r1.top } else { r2.top },
        right: if r1.right > r2.right {
            r1.right
        } else {
            r2.right
        },
        bottom: if r1.bottom > r2.bottom {
            r1.bottom
        } else {
            r2.bottom
        },
    }
}

#[no_mangle]
pub unsafe extern "C" fn yas_rect_split_lr(
    in_rect: *const YasLayerRect,
    split_count: u32,
    align_x: u32,
    flip_h: bool,
    out_rects: *mut YasLayerRect,
) {
    if in_rect.is_null() || out_rects.is_null() || split_count == 0 {
        return;
    }
    let mut tmp = *in_rect;
    let out = core::slice::from_raw_parts_mut(out_rects, split_count as usize);
    let split_w = ((tmp.right - tmp.left) as u32) / split_count;
    let aligned_w = ceil_to_multiple(split_w, align_x) as f32;
    for r in out.iter_mut() {
        let aligned_r = tmp.left + aligned_w;
        r.left = tmp.left;
        r.right = if tmp.right < aligned_r {
            tmp.right
        } else {
            aligned_r
        };
        r.top = tmp.top;
        r.bottom = tmp.bottom;
        tmp.left = r.right;
    }
    if flip_h && split_count > 1 {
        out[0].right = out[0].left + (out[1].right - out[1].left);
        out[1].left = out[0].right;
    }
}

#[no_mangle]
pub unsafe extern "C" fn yas_rect_split_tb(
    in_rect: *const YasLayerRect,
    split_count: u32,
    align_y: u32,
    flip_h: bool,
    out_rects: *mut YasLayerRect,
) {
    if in_rect.is_null() || out_rects.is_null() || split_count == 0 {
        return;
    }
    let mut tmp = *in_rect;
    let out = core::slice::from_raw_parts_mut(out_rects, split_count as usize);
    let split_h = ((tmp.bottom - tmp.top) as u32) / split_count;
    let aligned_h = ceil_to_multiple(split_h, align_y) as f32;
    for r in out.iter_mut() {
        let aligned_b = tmp.top + aligned_h;
        r.top = tmp.top;
        r.bottom = if tmp.bottom < aligned_b {
            tmp.bottom
        } else {
            aligned_b
        };
        r.left = tmp.left;
        r.right = tmp.right;
        tmp.top = r.bottom;
    }
    if flip_h && split_count > 1 {
        out[0].bottom = out[0].top + (out[1].bottom - out[1].top);
        out[1].top = out[0].bottom;
    }
}

#[no_mangle]
pub unsafe extern "C" fn yas_rect_map(
    src_domain: *const YasLayerRect,
    dst_domain: *const YasLayerRect,
    in_rect: *const YasLayerRect,
    out_rect: *mut YasLayerRect,
) {
    if src_domain.is_null() || dst_domain.is_null() || in_rect.is_null() || out_rect.is_null() {
        return;
    }
    let (s, d, i) = (&*src_domain, &*dst_domain, &*in_rect);
    if !s.is_valid() || !d.is_valid() || !i.is_valid() {
        return;
    }
    let x_off = s.left as i32;
    let y_off = s.top as i32;
    let mod_in = yas_rect_reposition(in_rect, -x_off, -y_off);
    let w_ratio = (d.right - d.left) as f64 / (s.right - s.left) as f64;
    let h_ratio = (d.bottom - d.top) as f64 / (s.bottom - s.top) as f64;
    let out = &mut *out_rect;
    out.left = floor_f64(d.left as f64 + w_ratio * mod_in.left as f64) as f32;
    out.top = floor_f64(d.top as f64 + h_ratio * mod_in.top as f64) as f32;
    out.right = floor_f64(d.left as f64 + w_ratio * mod_in.right as f64) as f32;
    out.bottom = floor_f64(d.top as f64 + h_ratio * mod_in.bottom as f64) as f32;
}

#[no_mangle]
pub unsafe extern "C" fn yas_rect_transform_hv(
    src_domain: *const YasLayerRect,
    in_rect: *const YasLayerRect,
    flip_h: bool,
    flip_v: bool,
    out_rect: *mut YasLayerRect,
) {
    if src_domain.is_null() || in_rect.is_null() || out_rect.is_null() {
        return;
    }
    let (s, i) = (&*src_domain, &*in_rect);
    if !s.is_valid() || !i.is_valid() {
        return;
    }
    let in_w = i.right - i.left;
    let in_h = i.bottom - i.top;
    let x_off = i.left - s.left;
    let y_off = i.top - s.top;
    let out = &mut *out_rect;
    *out = *i;
    if flip_h {
        out.right = s.right - x_off;
        out.left = out.right - in_w;
    }
    if flip_v {
        out.bottom = s.bottom - y_off;
        out.top = out.bottom - in_h;
    }
}

#[no_mangle]
pub unsafe extern "C" fn yas_rect_orientation(r: *const YasLayerRect) -> u32 {
    if r.is_null() {
        return 2; // kOrientationUnknown
    }
    let r = &*r;
    if !r.is_valid() {
        return 2;
    }
    if (r.right - r.left) < (r.bottom - r.top) {
        0 // kOrientationPortrait
    } else {
        1 // kOrientationLandscape
    }
}

#[no_mangle]
pub unsafe extern "C" fn yas_rect_crop_and_dst(
    crop: *const YasLayerRect,
    dst: *const YasLayerRect,
    rotated90: bool,
    crop_w: *mut f32,
    crop_h: *mut f32,
    dst_w: *mut f32,
    dst_h: *mut f32,
) -> i32 {
    if crop.is_null()
        || dst.is_null()
        || crop_w.is_null()
        || crop_h.is_null()
        || dst_w.is_null()
        || dst_h.is_null()
        || !(*crop).is_valid()
        || !(*dst).is_valid()
    {
        return 1;
    }
    let (c, d) = (&*crop, &*dst);
    let mut cw = c.right - c.left;
    let mut ch = c.bottom - c.top;
    if rotated90 {
        core::mem::swap(&mut cw, &mut ch);
    }
    *crop_w = cw;
    *crop_h = ch;
    *dst_w = d.right - d.left;
    *dst_h = d.bottom - d.top;
    0
}

#[no_mangle]
pub unsafe extern "C" fn yas_rect_scale_factor(
    crop: *const YasLayerRect,
    dst: *const YasLayerRect,
    rotated90: bool,
    scale_x: *mut f32,
    scale_y: *mut f32,
) -> i32 {
    if scale_x.is_null() || scale_y.is_null() {
        return 1;
    }
    let (mut cw, mut ch, mut dw, mut dh) = (1.0f32, 1.0f32, 1.0f32, 1.0f32);
    if yas_rect_crop_and_dst(crop, dst, rotated90, &mut cw, &mut ch, &mut dw, &mut dh) != 0 {
        return 1;
    }
    *scale_x = cw / dw;
    *scale_y = ch / dh;
    0
}

#[no_mangle]
pub extern "C" fn yas_compute_transform(rotation: f32, flip_h: bool, flip_v: bool) -> i32 {
    // Matches sdm::SdmTransform enum:
    // 0=90, 1=180, 2=270, 3=FlipH, 4=FlipV, 5=None
    let rot = rotation as i32;
    if flip_h && flip_v {
        match rot {
            90 => 2,
            180 => 5,
            270 => 0,
            _ => 1,
        }
    } else if flip_h {
        match rot {
            90 => 2,
            270 => 0,
            180 => 4,
            _ => 3,
        }
    } else if rot != 0 {
        match rot {
            90 => 0,
            270 => 2,
            180 => 1,
            _ => 5,
        }
    } else if flip_v {
        4
    } else {
        5
    }
}

#[no_mangle]
pub unsafe extern "C" fn yas_rect_split_from_left(
    factor: f32,
    src: *const YasLayerRect,
    start: f32,
    out: *mut YasLayerRect,
) {
    if src.is_null() || out.is_null() {
        return;
    }
    let s = &*src;
    let w = factor * (s.right - s.left);
    *out = YasLayerRect {
        left: start,
        top: s.top,
        right: start + w,
        bottom: s.bottom,
    };
}

#[no_mangle]
pub unsafe extern "C" fn yas_rect_split_from_right(
    factor: f32,
    src: *const YasLayerRect,
    start: f32,
    out: *mut YasLayerRect,
) {
    if src.is_null() || out.is_null() {
        return;
    }
    let s = &*src;
    let w = factor * (s.right - s.left);
    *out = YasLayerRect {
        left: start - w,
        top: s.top,
        right: start,
        bottom: s.bottom,
    };
}

#[no_mangle]
pub unsafe extern "C" fn yas_rect_split_from_top(
    factor: f32,
    src: *const YasLayerRect,
    start: f32,
    out: *mut YasLayerRect,
) {
    if src.is_null() || out.is_null() {
        return;
    }
    let s = &*src;
    let h = factor * (s.bottom - s.top);
    *out = YasLayerRect {
        left: s.left,
        top: start,
        right: s.right,
        bottom: start + h,
    };
}

#[no_mangle]
pub unsafe extern "C" fn yas_rect_split_from_bottom(
    factor: f32,
    src: *const YasLayerRect,
    start: f32,
    out: *mut YasLayerRect,
) {
    if src.is_null() || out.is_null() {
        return;
    }
    let s = &*src;
    let h = factor * (s.bottom - s.top);
    *out = YasLayerRect {
        left: s.left,
        top: start - h,
        right: s.right,
        bottom: start,
    };
}

#[no_mangle]
pub unsafe extern "C" fn yas_adjust_size(
    min_size: i32,
    bound_start: i32,
    bound_end: i32,
    input_start: *mut i32,
    input_end: *mut i32,
) {
    if input_start.is_null() || input_end.is_null() {
        return;
    }
    let mut start = *input_start;
    let mut end = *input_end;
    let corr = min_size - (end - start);
    start -= corr >> 1;
    end += (corr >> 1) + (corr & 1);
    if start < bound_start {
        start = bound_start;
        end = start + min_size;
    } else if end > bound_end {
        end = bound_end;
        start = end - min_size;
    }
    *input_start = start;
    *input_end = end;
}

#[no_mangle]
pub extern "C" fn yas_gcd_f32(mut a: f32, mut b: f32) -> f32 {
    if !a.is_finite() || !b.is_finite() {
        return 0.0;
    }
    if a < b {
        core::mem::swap(&mut a, &mut b);
    }
    while b != 0.0 && b.is_finite() {
        let tmp = b;
        b = fmod_f32(a, b);
        if !b.is_finite() {
            return 0.0;
        }
        a = tmp;
    }
    a
}

#[no_mangle]
pub extern "C" fn yas_lcm_f32(a: f32, b: f32) -> f32 {
    let g = yas_gcd_f32(a, b);
    if g == 0.0 {
        0.0
    } else {
        (a * b) / g
    }
}

#[no_mangle]
pub unsafe extern "C" fn yas_cwb_requested_mixer_count(
    cwb_roi: *const YasLayerRect,
    is_lm_tap: bool,
    num_split: u32,
    display_w: u32,
    mixer_w: u32,
    roi_block_partial: *mut bool,
) -> u32 {
    if cwb_roi.is_null() || num_split == 0 {
        if !roi_block_partial.is_null() {
            *roi_block_partial = false;
        }
        return 0;
    }
    let base_w = if is_lm_tap { mixer_w } else { display_w };
    let w_check = base_w / num_split;
    if w_check == 0 {
        if !roi_block_partial.is_null() {
            *roi_block_partial = false;
        }
        return 0;
    }
    let roi = &*cwb_roi;
    let left_u = roi.left as u32;
    let right_u = roi.right as u32;
    let beg = left_u / w_check;
    let end = right_u / w_check;
    let add = if right_u % w_check != 0 { 1u32 } else { 0u32 };
    if !roi_block_partial.is_null() {
        *roi_block_partial = (add != 0) || (left_u % w_check != 0);
    }
    end.wrapping_sub(beg).wrapping_add(add)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_intersection_union_contains() {
        let a = YasLayerRect { left: 0.0, top: 0.0, right: 1280.0, bottom: 2772.0 };
        let b = YasLayerRect { left: 100.0, top: 200.0, right: 1400.0, bottom: 1000.0 };
        let inter = unsafe { yas_rect_intersection(&a, &b) };
        assert_eq!(inter, YasLayerRect { left: 100.0, top: 200.0, right: 1280.0, bottom: 1000.0 });
        let uni = unsafe { yas_rect_union(&a, &b) };
        assert_eq!(uni, YasLayerRect { left: 0.0, top: 0.0, right: 1400.0, bottom: 2772.0 });
        assert!(unsafe { yas_rect_contains(&uni, &a) });
        assert!(!unsafe { yas_rect_contains(&a, &b) });
    }

    #[test]
    fn test_split_and_scale() {
        let r = YasLayerRect { left: 0.0, top: 0.0, right: 1280.0, bottom: 2772.0 };
        let mut out = [YasLayerRect::ZERO; 2];
        unsafe { yas_rect_split_lr(&r, 2, 2, false, out.as_mut_ptr()) };
        assert_eq!(out[0].right, 640.0);
        assert_eq!(out[1].left, 640.0);
        assert_eq!(out[1].right, 1280.0);

        let mut sx = 0.0;
        let mut sy = 0.0;
        assert_eq!(unsafe { yas_rect_scale_factor(&r, &out[0], false, &mut sx, &mut sy) }, 0);
        assert_eq!(sx, 2.0);
        assert_eq!(sy, 1.0);
        assert_eq!(yas_lcm_f32(12.0, 18.0), 36.0);
    }
}
