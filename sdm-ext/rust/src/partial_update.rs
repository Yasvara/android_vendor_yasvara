//! Clean-room `#![no_std]` zero-alloc SDM Partial Update (ROI) engine.
//! Replaces `PartialUpdateImpl` / `PartialUpdateSplit` / `PartialUpdateSrcSplit`
//! with fixed-size stack arrays (eliminates 51 `new`/`delete` sites per frame).

use crate::abi::{DisplayError_kErrorNone, DisplayError_kErrorNotSupported};
use crate::rect::YasRect;

pub const MAX_PU_LAYERS: usize = 32;
pub const MAX_PU_ROIS: usize = 4;

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct YasPuConfig {
    pub mixer_w: u32,
    pub mixer_h: u32,
    pub panel_w: u32,
    pub panel_h: u32,
    pub fb_w: u32,
    pub fb_h: u32,
    pub split_left: u32,
    pub min_roi_w: u32,
    pub min_roi_h: u32,
    pub left_align: u32,
    pub width_align: u32,
    pub top_align: u32,
    pub height_align: u32,
    pub max_roi_count: u32,
    pub is_src_split: u8,
    pub is_device_split: u8,
    pub is_video_mode: u8,
    pub partial_update_supported: u8,
    pub needs_roi_merge: u8,
    pub flip_h: u8,
    pub flip_v: u8,
    pub _pad: u8,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct YasPuLayerIn {
    pub dst_rect: YasRect,
    pub dirty_union: YasRect,
    pub flags: u32,
    pub has_dirty_rect: u8,
    pub updating: u8,
    pub skip: u8,
    pub is_cursor: u8,
}

#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct YasPuFrameIn {
    pub enable: u8,
    pub geometry_changed: u8,
    pub hdr_present: u8,
    pub cwb_present: u8,
    pub needs_full_roi: u8,
    pub _pad: [u8; 3],
    pub app_layer_count: u32,
    pub layers: [YasPuLayerIn; MAX_PU_LAYERS],
}

impl Default for YasPuFrameIn {
    fn default() -> Self {
        Self {
            enable: 1,
            geometry_changed: 0,
            hdr_present: 0,
            cwb_present: 0,
            needs_full_roi: 0,
            _pad: [0; 3],
            app_layer_count: 0,
            layers: [YasPuLayerIn::default(); MAX_PU_LAYERS],
        }
    }
}

#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct YasPuOut {
    pub error: i32,
    pub roi_split: u8,
    pub left_count: u8,
    pub right_count: u8,
    pub is_full_frame: u8,
    pub left_rois: [YasRect; MAX_PU_ROIS],
    pub right_rois: [YasRect; MAX_PU_ROIS],
}

impl Default for YasPuOut {
    fn default() -> Self {
        Self {
            error: DisplayError_kErrorNone,
            roi_split: 0,
            left_count: 0,
            right_count: 0,
            is_full_frame: 1,
            left_rois: [YasRect::ZERO; MAX_PU_ROIS],
            right_rois: [YasRect::ZERO; MAX_PU_ROIS],
        }
    }
}

#[derive(Copy, Clone, Debug, Default)]
pub struct YasPuEngine {
    pub cfg: YasPuConfig,
    pub enabled: bool,
    pub frames_total: u64,
    pub frames_partial: u64,
}

impl YasPuEngine {
    pub const fn new(cfg: YasPuConfig) -> Self {
        Self {
            cfg,
            enabled: true,
            frames_total: 0,
            frames_partial: 0,
        }
    }

    pub fn reconfigure(&mut self, cfg: YasPuConfig) {
        self.cfg = cfg;
    }

    pub fn start(&mut self, enable: bool) {
        self.enabled = enable;
    }

    #[inline]
    fn full_frame(&self) -> YasPuOut {
        let mut out = YasPuOut::default();
        let mw = self.cfg.mixer_w as f32;
        let mh = self.cfg.mixer_h as f32;
        let split_display = self.cfg.is_src_split == 0 && self.cfg.is_device_split != 0 && self.cfg.split_left > 0;
        out.roi_split = if split_display { 1 } else { 0 };
        out.is_full_frame = 1;
        out.error = DisplayError_kErrorNone;
        if split_display {
            let sl = self.cfg.split_left as f32;
            out.left_rois[0] = YasRect::new(0.0, 0.0, sl, mh);
            out.right_rois[0] = YasRect::new(sl, 0.0, mw, mh);
            out.left_count = 1;
            out.right_count = 1;
        } else {
            out.left_rois[0] = YasRect::new(0.0, 0.0, mw, mh);
            out.right_rois[0] = YasRect::ZERO;
            out.left_count = 1;
            out.right_count = 1;
        }
        out
    }

    pub fn generate_roi(&mut self, input: &YasPuFrameIn) -> YasPuOut {
        self.frames_total = self.frames_total.saturating_add(1);

        // Video-mode panels or disabled PU always emit clean full-frame ROI.
        if self.cfg.is_video_mode != 0
            || self.cfg.partial_update_supported == 0
            || !self.enabled
            || input.enable == 0
            || input.geometry_changed != 0
            || input.hdr_present != 0
            || input.cwb_present != 0
            || input.needs_full_roi != 0
            || self.cfg.mixer_w == 0
            || self.cfg.mixer_h == 0
        {
            return self.full_frame();
        }

        // Destination scaler active (mixer != panel): fall back to full frame safely.
        if self.cfg.panel_w > 0 && self.cfg.panel_h > 0
            && (self.cfg.mixer_w != self.cfg.panel_w || self.cfg.mixer_h != self.cfg.panel_h)
        {
            return self.full_frame();
        }

        let n = (input.app_layer_count as usize).min(MAX_PU_LAYERS);
        if n == 0 {
            return self.full_frame();
        }

        let fb_w = if self.cfg.fb_w > 0 { self.cfg.fb_w } else { self.cfg.mixer_w } as f32;
        let fb_h = if self.cfg.fb_h > 0 { self.cfg.fb_h } else { self.cfg.mixer_h } as f32;
        let src_dom = YasRect::new(0.0, 0.0, fb_w, fb_h);
        let dst_dom = YasRect::new(0.0, 0.0, self.cfg.mixer_w as f32, self.cfg.mixer_h as f32);

        let mut merged = YasRect::ZERO;
        let mut any_updating = false;
        let mut i = 0usize;
        while i < n {
            let l = &input.layers[i];
            if l.updating != 0 || l.skip != 0 {
                any_updating = true;
                let mut r = if l.has_dirty_rect != 0 && l.dirty_union.is_valid() {
                    l.dirty_union.intersect(l.dst_rect)
                } else {
                    l.dst_rect
                };
                r = YasRect::transform_hv(src_dom, r, self.cfg.flip_h != 0, self.cfg.flip_v != 0);
                r = YasRect::map_rect(src_dom, dst_dom, r);
                r = r.intersect(dst_dom);
                if r.is_valid() {
                    merged = merged.union(r);
                }
            }
            i += 1;
        }

        if !any_updating || !merged.is_valid() {
            return self.full_frame();
        }

        let aligned = merged.align_roi(
            self.cfg.mixer_w,
            self.cfg.mixer_h,
            self.cfg.left_align,
            self.cfg.width_align,
            self.cfg.top_align,
            self.cfg.height_align,
            self.cfg.min_roi_w,
            self.cfg.min_roi_h,
        );
        if !aligned.is_valid() {
            let mut out = self.full_frame();
            out.error = DisplayError_kErrorNotSupported;
            return out;
        }

        let full_area = (self.cfg.mixer_w as f32) * (self.cfg.mixer_h as f32);
        let roi_area = aligned.width() * aligned.height();
        if roi_area >= full_area * 0.98 {
            return self.full_frame();
        }

        let mut out = YasPuOut::default();
        out.error = DisplayError_kErrorNone;
        out.is_full_frame = 0;
        let split_display = self.cfg.is_src_split == 0 && self.cfg.is_device_split != 0 && self.cfg.split_left > 0;
        out.roi_split = if split_display { 1 } else { 0 };
        if split_display {
            let sl = self.cfg.split_left as f32;
            let left_half = YasRect::new(0.0, 0.0, sl, self.cfg.mixer_h as f32);
            let right_half = YasRect::new(sl, 0.0, self.cfg.mixer_w as f32, self.cfg.mixer_h as f32);
            let l_roi = aligned.intersect(left_half);
            let r_roi = aligned.intersect(right_half);
            out.left_rois[0] = l_roi;
            out.right_rois[0] = r_roi;
            out.left_count = 1;
            out.right_count = 1;
        } else {
            out.left_rois[0] = aligned;
            out.right_rois[0] = YasRect::ZERO;
            out.left_count = 1;
            out.right_count = 1;
        }
        self.frames_partial = self.frames_partial.saturating_add(1);
        out
    }
}
