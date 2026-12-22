//! Pure zero-alloc 2D rect geometry math for SDM PartialUpdate & Strategy.

#![allow(dead_code)]

#[repr(C)]
#[derive(Copy, Clone, Debug, Default, PartialEq)]
pub struct YasRect {
    pub left: f32,
    pub top: f32,
    pub right: f32,
    pub bottom: f32,
}

pub const TRANSFORM_FLIP_H: u32 = 1 << 0;
pub const TRANSFORM_FLIP_V: u32 = 1 << 1;
pub const TRANSFORM_ROT_90: u32 = 1 << 2;

impl YasRect {
    pub const ZERO: Self = Self {
        left: 0.0,
        top: 0.0,
        right: 0.0,
        bottom: 0.0,
    };

    #[inline]
    pub const fn new(left: f32, top: f32, right: f32, bottom: f32) -> Self {
        Self { left, top, right, bottom }
    }

    #[inline]
    pub fn width(self) -> f32 {
        self.right - self.left
    }

    #[inline]
    pub fn height(self) -> f32 {
        self.bottom - self.top
    }

    #[inline]
    pub fn is_valid(self) -> bool {
        (self.right - self.left) > 0.0 && (self.bottom - self.top) > 0.0
    }

    #[inline]
    pub fn is_congruent(self, other: Self) -> bool {
        #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
        unsafe {
            use core::arch::aarch64::{vceqq_f32, vld1q_f32, vminvq_u32};
            let a = vld1q_f32(&self.left as *const f32);
            let b = vld1q_f32(&other.left as *const f32);
            vminvq_u32(vceqq_f32(a, b)) == u32::MAX
        }
        #[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
        {
            self.left == other.left
                && self.top == other.top
                && self.right == other.right
                && self.bottom == other.bottom
        }
    }

    #[inline]
    pub fn intersect(self, other: Self) -> Self {
        if !self.is_valid() || !other.is_valid() {
            return Self::ZERO;
        }
        let out = {
            #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
            unsafe {
                use core::arch::aarch64::{
                    vcombine_f32, vget_high_f32, vget_low_f32, vld1q_f32, vmaxq_f32, vminq_f32,
                    vst1q_f32,
                };
                let a = vld1q_f32(&self.left as *const f32);
                let b = vld1q_f32(&other.left as *const f32);
                let max_ab = vmaxq_f32(a, b);
                let min_ab = vminq_f32(a, b);
                let res = vcombine_f32(vget_low_f32(max_ab), vget_high_f32(min_ab));
                let mut out = Self::ZERO;
                vst1q_f32(&mut out.left as *mut f32, res);
                out
            }
            #[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
            {
                let l = if self.left > other.left { self.left } else { other.left };
                let t = if self.top > other.top { self.top } else { other.top };
                let r = if self.right < other.right { self.right } else { other.right };
                let b = if self.bottom < other.bottom { self.bottom } else { other.bottom };
                Self::new(l, t, r, b)
            }
        };
        if out.right <= out.left || out.bottom <= out.top {
            Self::ZERO
        } else {
            out
        }
    }

    #[inline]
    pub fn union(self, other: Self) -> Self {
        if !self.is_valid() {
            return other;
        }
        if !other.is_valid() {
            return self;
        }
        #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
        unsafe {
            use core::arch::aarch64::{
                vcombine_f32, vget_high_f32, vget_low_f32, vld1q_f32, vmaxq_f32, vminq_f32,
                vst1q_f32,
            };
            let a = vld1q_f32(&self.left as *const f32);
            let b = vld1q_f32(&other.left as *const f32);
            let min_ab = vminq_f32(a, b);
            let max_ab = vmaxq_f32(a, b);
            let res = vcombine_f32(vget_low_f32(min_ab), vget_high_f32(max_ab));
            let mut out = Self::ZERO;
            vst1q_f32(&mut out.left as *mut f32, res);
            out
        }
        #[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
        {
            Self::new(
                if self.left < other.left { self.left } else { other.left },
                if self.top < other.top { self.top } else { other.top },
                if self.right > other.right { self.right } else { other.right },
                if self.bottom > other.bottom { self.bottom } else { other.bottom },
            )
        }
    }

    #[inline]
    pub fn contains(self, inner: Self) -> bool {
        if !self.is_valid() || !inner.is_valid() {
            return false;
        }
        #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
        unsafe {
            use core::arch::aarch64::{
                vcgeq_f32, vcleq_f32, vcombine_u32, vget_high_u32, vget_low_u32, vld1q_f32,
                vminvq_u32,
            };
            let a = vld1q_f32(&self.left as *const f32);
            let b = vld1q_f32(&inner.left as *const f32);
            let le_lt = vcleq_f32(a, b);
            let ge_rb = vcgeq_f32(a, b);
            let mask = vcombine_u32(vget_low_u32(le_lt), vget_high_u32(ge_rb));
            vminvq_u32(mask) == u32::MAX
        }
        #[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
        {
            self.left <= inner.left
                && self.top <= inner.top
                && self.right >= inner.right
                && self.bottom >= inner.bottom
        }
    }

    /// Exact SDM `Subtract(rect1, rect2)`: if `rect2` covers the full width or height
    /// of `rect1` along an edge, trims `rect1`; otherwise returns `rect1` unchanged.
    #[inline]
    pub fn subtract(self, cut: Self) -> Self {
        let inter = self.intersect(cut);
        if !inter.is_valid() {
            return self;
        }
        if inter.is_congruent(self) {
            return Self::ZERO;
        }
        let mut r = self;
        // Full horizontal span cut from top or bottom
        if inter.left <= r.left && inter.right >= r.right {
            if inter.top <= r.top {
                r.top = inter.bottom;
            } else if inter.bottom >= r.bottom {
                r.bottom = inter.top;
            }
        }
        // Full vertical span cut from left or right
        if inter.top <= r.top && inter.bottom >= r.bottom {
            if inter.left <= r.left {
                r.left = inter.right;
            } else if inter.right >= r.right {
                r.right = inter.left;
            }
        }
        if r.is_valid() { r } else { Self::ZERO }
    }

    /// Maps `in_rect` from `src_domain` into `dst_domain` (SDM `MapRect`).
    #[inline]
    pub fn map_rect(src_domain: Self, dst_domain: Self, in_rect: Self) -> Self {
        if !src_domain.is_valid() || !dst_domain.is_valid() || !in_rect.is_valid() {
            return Self::ZERO;
        }
        let sx = dst_domain.width() / src_domain.width();
        let sy = dst_domain.height() / src_domain.height();
        Self::new(
            dst_domain.left + (in_rect.left - src_domain.left) * sx,
            dst_domain.top + (in_rect.top - src_domain.top) * sy,
            dst_domain.left + (in_rect.right - src_domain.left) * sx,
            dst_domain.top + (in_rect.bottom - src_domain.top) * sy,
        )
    }

    /// Applies panel H/V flip within `domain` (SDM `TransformHV`).
    #[inline]
    pub fn transform_hv(domain: Self, in_rect: Self, flip_h: bool, flip_v: bool) -> Self {
        if !in_rect.is_valid() {
            return Self::ZERO;
        }
        let (l, r) = if flip_h {
            (domain.right - in_rect.right, domain.right - in_rect.left)
        } else {
            (in_rect.left, in_rect.right)
        };
        let (t, b) = if flip_v {
            (domain.bottom - in_rect.bottom, domain.bottom - in_rect.top)
        } else {
            (in_rect.top, in_rect.bottom)
        };
        Self::new(l, t, r, b)
    }

    /// Aligns integer ROI coordinates outward to panel alignment and minimum size rules,
    /// clamped inside `[0, max_w] x [0, max_h]`.
    pub fn align_roi(
        self,
        max_w: u32,
        max_h: u32,
        left_align: u32,
        width_align: u32,
        top_align: u32,
        height_align: u32,
        min_w: u32,
        min_h: u32,
    ) -> Self {
        if !self.is_valid() || max_w == 0 || max_h == 0 {
            return Self::ZERO;
        }
        let la = if left_align == 0 { 1 } else { left_align };
        let wa = if width_align == 0 { 1 } else { width_align };
        let ta = if top_align == 0 { 1 } else { top_align };
        let ha = if height_align == 0 { 1 } else { height_align };

        let raw_l = if self.left < 0.0 { 0 } else { self.left as u32 };
        let raw_t = if self.top < 0.0 { 0 } else { self.top as u32 };
        let raw_r = ceil_u32(self.right).min(max_w);
        let raw_b = ceil_u32(self.bottom).min(max_h);
        if raw_r <= raw_l || raw_b <= raw_t {
            return Self::ZERO;
        }

        let mut l = (raw_l / la) * la;
        let mut t = (raw_t / ta) * ta;
        let mut w = align_up_u32((raw_r - l).max(min_w), wa);
        let mut h = align_up_u32((raw_b - t).max(min_h), ha);

        if l + w > max_w {
            if w >= max_w {
                l = 0;
                w = max_w;
            } else {
                l = ((max_w - w) / la) * la;
                w = align_up_u32(max_w - l, wa).min(max_w - l);
            }
        }
        if t + h > max_h {
            if h >= max_h {
                t = 0;
                h = max_h;
            } else {
                t = ((max_h - h) / ta) * ta;
                h = align_up_u32(max_h - t, ha).min(max_h - t);
            }
        }

        Self::new(l as f32, t as f32, (l + w) as f32, (t + h) as f32)
    }
}

#[inline]
pub fn ceil_u32(v: f32) -> u32 {
    if v <= 0.0 {
        return 0;
    }
    let i = v as u32;
    if (i as f32) < v { i.saturating_add(1) } else { i }
}

#[inline]
pub fn align_up_u32(v: u32, align: u32) -> u32 {
    if align <= 1 {
        return v;
    }
    let rem = v % align;
    if rem == 0 { v } else { v.saturating_add(align - rem) }
}
