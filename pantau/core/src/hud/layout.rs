// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Pure-Rust 5-widget Material You HUD compositor, dirty-rect tracker, and ping-pong renderer.
//!
//! Widgets:
//! - `0 · Classic`: big FPS + CPU / GPU / RAM / NET / PWR card
//! - `1 · Mini`: ultra-compact **top-edge docked (`y = 0`)** customizable bar (`STYLE_MICRO` 20px)
//! - `2 · Processes`: Scene-inspired Material You list with real cached 28×28 app icons, prebaked
//!   monochrome kernel/HAL/thread icons, `Apps`/`All`/`Threads` modes, smart 1-line shortening,
//!   and 3px CPU micro-bars
//! - `3 · Temp`: compact CPU / GPU / BAT temperature pill
//! - `4 · Network`: unified **1-graph** Wi-Fi + Mobile Data + Upload chart + passive kernel RTT/jitter
//!
//! Zero `core::fmt`, zero heap allocations on steady ticks!

use crate::abi::{
    SnapshotCopy, LINK_CELL, LINK_ETH, LINK_VPN, LINK_WIFI, METRIC_HIST_LEN,
};
use crate::hud::atlas::{
    AtlasView, MappedAtlas, STYLE_LABEL, STYLE_MICRO, STYLE_VALUE, SYM_DEGREE, SYM_DOWN,
    SYM_ELLIPSIS, SYM_EMDASH, SYM_MIDDOT, SYM_PLUSMINUS, SYM_UP,
};
use crate::hud::icons::{shorten_proc_name, IconCache, ICON_DIM};
use crate::hud::{
    blit_alpha8, blit_rgba_sprite_scaled, draw_line_blend, draw_mini_icon,
    draw_ring_gauge, fill_rect_blend, fmt_deci_ascii, fmt_u32_ascii, render_rounded_bg_stroked,
    render_top_docked_bg, restore_dirty_rect, runs_equal, GlyphCmd, MiniIconKind, Rgba,
};
use crate::schema::{field, mini_anchor, HudProfile, WidgetId, WIDGET_COUNT};
use crate::sys::{boottime_ns, thread_cpu_ns};

pub const MAX_CMDS: usize = 384;
pub const MAX_RECTS: usize = 36;
pub const MAX_RINGS: usize = 4;
pub const MAX_ICONS: usize = 8;
pub const MAX_MINI_ICONS: usize = 10;
const NET_GRAPH_SAMPLES: usize = 48;

const HOT_SOC_DECI_C: i16 = 700; // 70.0 °C
const HOT_BAT_DECI_C: i16 = 420; // 42.0 °C

/// Monet palette indices embedded in [`GlyphCmd::color_idx`].
const COL_PRIMARY: u8 = 0;    // Material You primary (blue/accent)
const COL_ON_SURFACE: u8 = 1; // Primary text
const COL_VARIANT: u8 = 2;    // Secondary / label text
const COL_ERROR: u8 = 3;      // Hot / high load warning
const COL_TERTIARY: u8 = 4;   // Mobile Data mint-green accent
const COL_AMBER: u8 = 5;      // Upload (Tx) amber accent

/// Per-widget action plan handed across FFI to `daemon/hud.cpp`.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct HudWidgetPlan {
    pub enabled: bool,
    pub needs_resize: bool,
    pub needs_redraw: bool,
    pub skip_screenshot: bool,
    pub w: u32,
    pub h: u32,
    pub x: i32,
    pub y: i32,
}

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
struct RectCmd {
    x: i16,
    y: i16,
    w: u16,
    h: u16,
    rgba: Rgba,
}

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
struct RingCmd {
    cx: i16,
    cy: i16,
    r_outer: u16,
    thickness: u16,
    permille: u16,
    fg: Rgba,
    track: Rgba,
}

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
struct IconCmd {
    x: i16,
    y: i16,
    uid: u32,
}

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
struct MiniIconCmd {
    x: i16,
    y: i16,
    kind: MiniIconKind,
    level_permille: u16,
    flags: u8,
    phase: u8,
    fg: Rgba,
    fg2: Rgba,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct NetGraphState {
    active: bool,
    x: i16,
    y: i16,
    w: u16,
    h: u16,
    count: u16,
    max_kbps: u32,
    wifi_rx: [u32; NET_GRAPH_SAMPLES],
    cell_rx: [u32; NET_GRAPH_SAMPLES],
    tx: [u32; NET_GRAPH_SAMPLES],
}

impl Default for NetGraphState {
    fn default() -> Self {
        Self {
            active: false,
            x: 0,
            y: 0,
            w: 0,
            h: 0,
            count: 0,
            max_kbps: 0,
            wifi_rx: [0; NET_GRAPH_SAMPLES],
            cell_rx: [0; NET_GRAPH_SAMPLES],
            tx: [0; NET_GRAPH_SAMPLES],
        }
    }
}

#[derive(Copy, Clone, Debug, Default)]
struct BBox {
    x0: u16,
    y0: u16,
    x1: u16,
    y1: u16,
}

impl BBox {
    #[inline]
    fn empty() -> Self {
        Self { x0: u16::MAX, y0: u16::MAX, x1: 0, y1: 0 }
    }
    #[inline]
    fn is_empty(&self) -> bool {
        self.x0 >= self.x1 || self.y0 >= self.y1
    }
    #[inline]
    fn include(&mut self, x0: i32, y0: i32, x1: i32, y1: i32, max_w: u16, max_h: u16) {
        let cx0 = x0.clamp(0, max_w as i32) as u16;
        let cy0 = y0.clamp(0, max_h as i32) as u16;
        let cx1 = x1.clamp(0, max_w as i32) as u16;
        let cy1 = y1.clamp(0, max_h as i32) as u16;
        if cx0 < cx1 && cy0 < cy1 {
            self.x0 = self.x0.min(cx0);
            self.y0 = self.y0.min(cy0);
            self.x1 = self.x1.max(cx1);
            self.y1 = self.y1.max(cy1);
        }
    }
    #[inline]
    fn union(&self, other: &Self) -> Self {
        if self.is_empty() {
            return *other;
        }
        if other.is_empty() {
            return *self;
        }
        Self {
            x0: self.x0.min(other.x0),
            y0: self.y0.min(other.y0),
            x1: self.x1.max(other.x1),
            y1: self.y1.max(other.y1),
        }
    }
}

struct WidgetSlot {
    w: u32,
    h: u32,
    bg_template: Vec<u8>,
    bg_version: u32,
    slot_bg_version: [u32; 2],
    slot_bbox: [BBox; 2],
    prev_cmds: [GlyphCmd; MAX_CMDS],
    prev_len: usize,
    curr_cmds: [GlyphCmd; MAX_CMDS],
    curr_len: usize,
    prev_rects: [RectCmd; MAX_RECTS],
    prev_rect_len: usize,
    curr_rects: [RectCmd; MAX_RECTS],
    curr_rect_len: usize,
    prev_rings: [RingCmd; MAX_RINGS],
    prev_ring_len: usize,
    curr_rings: [RingCmd; MAX_RINGS],
    curr_ring_len: usize,
    prev_icons: [IconCmd; MAX_ICONS],
    prev_icon_len: usize,
    curr_icons: [IconCmd; MAX_ICONS],
    curr_icon_len: usize,
    prev_mini_icons: [MiniIconCmd; MAX_MINI_ICONS],
    prev_mini_icon_len: usize,
    curr_mini_icons: [MiniIconCmd; MAX_MINI_ICONS],
    curr_mini_icon_len: usize,
    prev_icon_gen: u32,
    prev_graph: NetGraphState,
    curr_graph: NetGraphState,
    curr_bbox: BBox,
    last_plan: HudWidgetPlan,
}

impl Default for WidgetSlot {
    fn default() -> Self {
        Self {
            w: 0,
            h: 0,
            bg_template: Vec::new(),
            bg_version: 0,
            slot_bg_version: [0; 2],
            slot_bbox: [BBox::empty(), BBox::empty()],
            prev_cmds: [GlyphCmd::default(); MAX_CMDS],
            prev_len: 0,
            curr_cmds: [GlyphCmd::default(); MAX_CMDS],
            curr_len: 0,
            prev_rects: [RectCmd::default(); MAX_RECTS],
            prev_rect_len: 0,
            curr_rects: [RectCmd::default(); MAX_RECTS],
            curr_rect_len: 0,
            prev_rings: [RingCmd::default(); MAX_RINGS],
            prev_ring_len: 0,
            curr_rings: [RingCmd::default(); MAX_RINGS],
            curr_ring_len: 0,
            prev_icons: [IconCmd::default(); MAX_ICONS],
            prev_icon_len: 0,
            curr_icons: [IconCmd::default(); MAX_ICONS],
            curr_icon_len: 0,
            prev_mini_icons: [MiniIconCmd::default(); MAX_MINI_ICONS],
            prev_mini_icon_len: 0,
            curr_mini_icons: [MiniIconCmd::default(); MAX_MINI_ICONS],
            curr_mini_icon_len: 0,
            prev_icon_gen: 0,
            prev_graph: NetGraphState::default(),
            curr_graph: NetGraphState::default(),
            curr_bbox: BBox::empty(),
            last_plan: HudWidgetPlan::default(),
        }
    }
}

/// Complete Monet-themed 5-widget native HUD compositor.
pub struct HudCompositor {
    mapped_atlas: Option<MappedAtlas>,
    fallback_atlas: Vec<u8>,
    icons: IconCache,
    surface_rgb: [u8; 3],
    palette: [Rgba; 6], // [primary, on_surface, variant, error, tertiary_mint, amber_tx]
    theme_gen: u32,
    rotation: u8, // 0=portrait, 1=landscape (90/270)
    disp_w: u32,
    disp_h: u32,
    classic_anim_start_ns: u64,
    classic_anim_from: f32,
    classic_anim_to: f32,
    classic_anim_cur: f32,
    classic_anim_init: bool,
    procs_anim_start_ns: u64,
    procs_anim_from: f32,
    procs_anim_to: f32,
    procs_anim_cur: f32,
    procs_anim_init: bool,
    widgets: [WidgetSlot; WIDGET_COUNT],
}

impl Default for HudCompositor {
    fn default() -> Self {
        Self::new()
    }
}

impl HudCompositor {
    pub fn new() -> Self {
        let mapped = MappedAtlas::open_default();
        let fallback = if mapped.is_none() {
            crate::hud::atlas::build_synthetic_atlas()
        } else {
            Vec::new()
        };
        Self {
            mapped_atlas: mapped,
            fallback_atlas: fallback,
            icons: IconCache::new(),
            // Material 3 dark defaults until PentasService pushes Monet dynamic colours.
            surface_rgb: [16, 18, 23],
            palette: [
                [168, 199, 250, 255], // 0: primary (Wi-Fi / accent)
                [227, 226, 230, 255], // 1: onSurface
                [196, 198, 208, 255], // 2: onSurfaceVariant
                [242, 184, 181, 255], // 3: error
                [110, 231, 183, 255], // 4: tertiary mint (Mobile Data 5G/4G)
                [251, 191, 36, 255],  // 5: amber (Upload Tx)
            ],
            theme_gen: 1,
            rotation: 0,
            disp_w: 1280,
            disp_h: 2772,
            classic_anim_start_ns: 0,
            classic_anim_from: 1.0,
            classic_anim_to: 1.0,
            classic_anim_cur: 1.0,
            classic_anim_init: false,
            procs_anim_start_ns: 0,
            procs_anim_from: 1.0,
            procs_anim_to: 1.0,
            procs_anim_cur: 1.0,
            procs_anim_init: false,
            widgets: [
                WidgetSlot::default(),
                WidgetSlot::default(),
                WidgetSlot::default(),
                WidgetSlot::default(),
                WidgetSlot::default(),
            ],
        }
    }

    #[inline]
    fn atlas(&self) -> Option<AtlasView<'_>> {
        if let Some(m) = &self.mapped_atlas {
            m.view()
        } else {
            AtlasView::open(&self.fallback_atlas)
        }
    }

    /// Updates cached app label and 28×28 RGBA icon for `uid` (pushed lazily from `PentasService`).
    pub fn put_uid_meta(&mut self, uid: u32, label: &[u8], rgba: &[u8]) {
        self.icons.put(uid, label, rgba);
    }

    #[inline]
    pub fn uid_label(&self, uid: u32) -> Option<&[u8]> {
        self.icons.label_of(uid)
    }

    /// Updates Monet dynamic dark colours (`[surface, primary, onSurface, onSurfaceVariant]` ARGB).
    pub fn set_monet_argb(&mut self, argb: &[u32; 4]) {
        let unpack = |c: u32| -> Rgba {
            [((c >> 16) & 0xff) as u8, ((c >> 8) & 0xff) as u8, (c & 0xff) as u8, 255]
        };
        let surf = unpack(argb[0]);
        let next_rgb = [surf[0], surf[1], surf[2]];
        let next_pal = [
            unpack(argb[1]),
            unpack(argb[2]),
            unpack(argb[3]),
            [242, 184, 181, 255],
            [110, 231, 183, 255],
            [251, 191, 36, 255],
        ];
        if next_rgb != self.surface_rgb || next_pal != self.palette {
            self.surface_rgb = next_rgb;
            self.palette = next_pal;
            self.theme_gen = self.theme_gen.wrapping_add(1).max(1);
        }
    }

    pub fn set_display(&mut self, rotation: u8, width_px: u32, height_px: u32) {
        self.rotation = rotation & 3;
        if width_px > 0 && height_px > 0 {
            self.disp_w = width_px;
            self.disp_h = height_px;
        }
    }

    /// Recomputes layout & dirty status for widget `idx` (0 heap allocations on steady ticks!).
    /// Starts a smooth 180 ms cubic ease-out expand/collapse animation for Classic HUD.
    pub fn trigger_classic_anim(&mut self, collapsed: bool, now_ns: u64) {
        let target = if collapsed { 0.0f32 } else { 1.0f32 };
        if !self.classic_anim_init {
            self.classic_anim_cur = 1.0 - target;
            self.classic_anim_init = true;
        }
        self.classic_anim_from = self.classic_anim_cur;
        self.classic_anim_to = target;
        self.classic_anim_start_ns = now_ns;
    }

    pub fn trigger_procs_anim(&mut self, collapsed: bool, now_ns: u64) {
        let target = if collapsed { 0.0f32 } else { 1.0f32 };
        if !self.procs_anim_init {
            self.procs_anim_cur = 1.0 - target;
            self.procs_anim_init = true;
        }
        self.procs_anim_from = self.procs_anim_cur;
        self.procs_anim_to = target;
        self.procs_anim_start_ns = now_ns;
    }

    #[inline]
    pub fn is_animating(&self) -> bool {
        (self.classic_anim_init && (self.classic_anim_cur - self.classic_anim_to).abs() > 0.002)
            || (self.procs_anim_init && (self.procs_anim_cur - self.procs_anim_to).abs() > 0.002)
    }

    fn sample_procs_expand_t(&mut self, collapsed: bool) -> f32 {
        let target = if collapsed { 0.0f32 } else { 1.0f32 };
        if !self.procs_anim_init {
            self.procs_anim_init = true;
            self.procs_anim_from = target;
            self.procs_anim_to = target;
            self.procs_anim_cur = target;
            return target;
        }
        if (self.procs_anim_to - target).abs() > 0.01 {
            self.trigger_procs_anim(collapsed, boottime_ns());
        }
        if (self.procs_anim_cur - self.procs_anim_to).abs() <= 0.002 {
            self.procs_anim_cur = self.procs_anim_to;
            return self.procs_anim_cur;
        }
        let elapsed = boottime_ns().saturating_sub(self.procs_anim_start_ns);
        const DUR_NS: f32 = 160_000_000.0; // 160 ms silky morph
        let raw = (elapsed as f32 / DUR_NS).clamp(0.0, 1.0);
        let inv = 1.0 - raw;
        let eased = 1.0 - inv * inv * inv;
        self.procs_anim_cur = self.procs_anim_from + (self.procs_anim_to - self.procs_anim_from) * eased;
        if raw >= 1.0 {
            self.procs_anim_cur = self.procs_anim_to;
        }
        self.procs_anim_cur
    }

    fn sample_classic_expand_t(&mut self, collapsed: bool) -> f32 {
        let target = if collapsed { 0.0f32 } else { 1.0f32 };
        if !self.classic_anim_init {
            self.classic_anim_init = true;
            self.classic_anim_from = target;
            self.classic_anim_to = target;
            self.classic_anim_cur = target;
            return target;
        }
        if (self.classic_anim_to - target).abs() > 0.01 {
            self.trigger_classic_anim(collapsed, boottime_ns());
        }
        if (self.classic_anim_cur - self.classic_anim_to).abs() <= 0.002 {
            self.classic_anim_cur = self.classic_anim_to;
            return self.classic_anim_cur;
        }
        let elapsed = boottime_ns().saturating_sub(self.classic_anim_start_ns);
        const DUR_NS: f32 = 180_000_000.0; // 180 ms silky drawer sweep
        let raw = (elapsed as f32 / DUR_NS).clamp(0.0, 1.0);
        let inv = 1.0 - raw;
        let eased = 1.0 - inv * inv * inv; // cubic ease-out
        self.classic_anim_cur = self.classic_anim_from + (self.classic_anim_to - self.classic_anim_from) * eased;
        if raw >= 1.0 {
            self.classic_anim_cur = self.classic_anim_to;
        }
        self.classic_anim_cur
    }

    pub fn plan_widget(
        &mut self,
        idx: usize,
        hud_visible: bool,
        profile: &HudProfile,
        snap: &SnapshotCopy,
    ) -> HudWidgetPlan {
        if idx >= WIDGET_COUNT {
            return HudWidgetPlan::default();
        }
        let wid = match idx {
            0 => WidgetId::Classic,
            1 => WidgetId::Mini,
            2 => WidgetId::Processes,
            3 => WidgetId::Temp,
            _ => WidgetId::Network,
        };
        if !hud_visible || !profile.widget_enabled(wid) {
            let plan = HudWidgetPlan::default();
            let slot = &mut self.widgets[idx];
            slot.last_plan = plan;
            slot.slot_bg_version = [0, 0];
            slot.slot_bbox = [BBox::empty(), BBox::empty()];
            slot.prev_len = 0;
            slot.prev_rect_len = 0;
            slot.prev_ring_len = 0;
            slot.prev_icon_len = 0;
            slot.prev_mini_icon_len = 0;
            slot.prev_graph.active = false;
            return plan;
        }

        let mut cmds = [GlyphCmd::default(); MAX_CMDS];
        let mut rects = [RectCmd::default(); MAX_RECTS];
        let mut rlen = 0usize;
        let mut rings = [RingCmd::default(); MAX_RINGS];
        let mut ring_len = 0usize;
        let mut icons = [IconCmd::default(); MAX_ICONS];
        let mut ilen = 0usize;
        let mut mini_icons = [MiniIconCmd::default(); MAX_MINI_ICONS];
        let mut milen = 0usize;
        let mut graph = NetGraphState::default();
        let classic_expand_t = if wid == WidgetId::Classic {
            self.sample_classic_expand_t(profile.widget_collapsed(WidgetId::Classic))
        } else {
            1.0
        };
        let procs_expand_t = if wid == WidgetId::Processes {
            self.sample_procs_expand_t(profile.widget_collapsed(WidgetId::Processes))
        } else {
            1.0
        };
        let collapsed = wid != WidgetId::Mini
            && wid != WidgetId::Classic
            && wid != WidgetId::Processes
            && profile.widget_collapsed(wid);
        let mut card_w_override: u32 = 0;
        let mut card_h_override: u32 = 0;

        let (w, h, len, mut bbox) = {
            let Some(atlas) = self.atlas() else {
                return HudWidgetPlan::default();
            };
            if collapsed {
                layout_collapsed_pill(
                    wid,
                    &atlas,
                    profile,
                    snap,
                    &self.icons,
                    &self.palette,
                    &mut cmds,
                    &mut mini_icons,
                    &mut milen,
                )
            } else {
                match wid {
                    WidgetId::Classic => {
                        let (bw, bh, cw, ch, clen, cbbox) = layout_classic(
                            &atlas,
                            profile,
                            snap,
                            &self.palette,
                            classic_expand_t,
                            &mut cmds,
                            &mut rects,
                            &mut rlen,
                            &mut rings,
                            &mut ring_len,
                        );
                        card_w_override = cw;
                        card_h_override = ch;
                        (bw, bh, clen, cbbox)
                    }
                    WidgetId::Mini => layout_mini(
                        &atlas,
                        profile,
                        snap,
                        &self.palette,
                        &mut cmds,
                        &mut rects,
                        &mut rlen,
                        &mut mini_icons,
                        &mut milen,
                    ),
                    WidgetId::Processes => {
                        let (bw, bh, cw, ch, plen, pbbox) = layout_processes(
                            &atlas,
                            profile,
                            snap,
                            &self.icons,
                            &self.palette,
                            procs_expand_t,
                            &mut cmds,
                            &mut rects,
                            &mut rlen,
                            &mut icons,
                            &mut ilen,
                            &mut mini_icons,
                            &mut milen,
                        );
                        card_w_override = cw;
                        card_h_override = ch;
                        (bw, bh, plen, pbbox)
                    }
                    WidgetId::Temp => layout_temp(&atlas, profile, snap, &mut cmds),
                    WidgetId::Network => layout_network(&atlas, snap, &mut cmds, &mut graph),
                }
            }
        };

        for r in &rects[..rlen] {
            bbox.include(
                r.x as i32,
                r.y as i32,
                r.x as i32 + r.w as i32,
                r.y as i32 + r.h as i32,
                w as u16,
                h as u16,
            );
        }
        for rg in &rings[..ring_len] {
            let rad = rg.r_outer as i32 + 2;
            bbox.include(
                rg.cx as i32 - rad,
                rg.cy as i32 - rad,
                rg.cx as i32 + rad,
                rg.cy as i32 + rad,
                w as u16,
                h as u16,
            );
        }
        for ic in &icons[..ilen] {
            bbox.include(
                ic.x as i32,
                ic.y as i32,
                ic.x as i32 + ICON_DIM as i32,
                ic.y as i32 + ICON_DIM as i32,
                w as u16,
                h as u16,
            );
        }
        for mi in &mini_icons[..milen] {
            let iw = if mi.kind == MiniIconKind::Battery { 18 } else { 16 };
            bbox.include(
                mi.x as i32,
                mi.y as i32,
                mi.x as i32 + iw,
                mi.y as i32 + 16,
                w as u16,
                h as u16,
            );
        }
        if graph.active {
            bbox.include(
                graph.x as i32,
                graph.y as i32,
                graph.x as i32 + graph.w as i32,
                graph.y as i32 + graph.h as i32,
                w as u16,
                h as u16,
            );
        }

        let is_top_docked = wid == WidgetId::Mini && profile.mini_anchor != mini_anchor::FREE;
        let slot = &mut self.widgets[idx];
        let needs_resize = slot.w != w || slot.h != h;
        let card_w = if card_w_override > 0 && card_w_override < w {
            card_w_override
        } else {
            w
        };
        let card_h = if card_h_override > 0 && card_h_override < h {
            card_h_override
        } else {
            h
        };
        let bg_key = self
            .theme_gen
            .wrapping_mul(513)
            .wrapping_add(profile.opacity_u8 as u32 * 2 + is_top_docked as u32)
            .wrapping_mul(1021)
            .wrapping_add(card_w)
            .wrapping_mul(1021)
            .wrapping_add(card_h);
        let bg_stale = needs_resize || slot.bg_version != bg_key;

        if bg_stale {
            let bytes_needed = (w as usize) * (h as usize) * 4;
            slot.bg_template.resize(bytes_needed, 0);
            let p_col = self.palette[COL_PRIMARY as usize];
            if is_top_docked {
                // Flush top-edge docked bar: pure bezel-black at y=0, flat top edge, rounded bottom.
                let dock_alpha = profile.opacity_u8.max(244);
                render_top_docked_bg(
                    &mut slot.bg_template,
                    w as usize,
                    h as usize,
                    14.0,
                    [0, 0, 0, dock_alpha],
                    [p_col[0], p_col[1], p_col[2], 64],
                );
            } else {
                let radius = if collapsed {
                    20.0
                } else {
                    match wid {
                        WidgetId::Classic | WidgetId::Processes => 16.0,
                        WidgetId::Mini | WidgetId::Temp => 18.0,
                        _ => 22.0,
                    }
                };
                if card_w < w || card_h < h {
                    // Mid-animation Classic morph: clear full buffer to transparent, then render
                    // the rounded card at interpolated `(card_w, card_h)` into top-left (0 reallocs!).
                    slot.bg_template.fill(0);
                    let mut tmp = vec![0u8; (card_w as usize) * (card_h as usize) * 4];
                    render_rounded_bg_stroked(
                        &mut tmp,
                        card_w as usize,
                        card_h as usize,
                        radius,
                        [self.surface_rgb[0], self.surface_rgb[1], self.surface_rgb[2], profile.opacity_u8],
                        [p_col[0], p_col[1], p_col[2], 56],
                    );
                    let copy_bytes = (card_w as usize) * 4;
                    let stride_bytes = (w as usize) * 4;
                    for row in 0..(card_h as usize) {
                        let s0 = row * copy_bytes;
                        let d0 = row * stride_bytes;
                        slot.bg_template[d0..d0 + copy_bytes]
                            .copy_from_slice(&tmp[s0..s0 + copy_bytes]);
                    }
                } else {
                    render_rounded_bg_stroked(
                        &mut slot.bg_template,
                        w as usize,
                        h as usize,
                        radius,
                        [self.surface_rgb[0], self.surface_rgb[1], self.surface_rgb[2], profile.opacity_u8],
                        [p_col[0], p_col[1], p_col[2], 56],
                    );
                }
                if wid == WidgetId::Network && graph.active {
                    // Bake chart inset background & 2 hairline grid lines ONCE into bg_template!
                    let gx = graph.x as i32;
                    let gy = graph.y as i32;
                    let gw = graph.w as i32;
                    let gh = graph.h as i32;
                    fill_rect_blend(&mut slot.bg_template, w as usize, w as usize, h as usize, gx, gy, gw, gh, [255, 255, 255, 14]);
                    fill_rect_blend(&mut slot.bg_template, w as usize, w as usize, h as usize, gx, gy + gh / 3, gw, 1, [255, 255, 255, 22]);
                    fill_rect_blend(&mut slot.bg_template, w as usize, w as usize, h as usize, gx, gy + (gh * 2) / 3, gw, 1, [255, 255, 255, 22]);
                }
            }
            slot.w = w;
            slot.h = h;
            slot.bg_version = bg_key;
            slot.slot_bg_version = [0, 0];
            slot.slot_bbox = [BBox::empty(), BBox::empty()];
            slot.prev_len = 0;
            slot.prev_rect_len = 0;
            slot.prev_ring_len = 0;
            slot.prev_icon_len = 0;
            slot.prev_mini_icon_len = 0;
            slot.prev_graph.active = false;
        }

        let icon_gen = self.icons.generation();
        let changed = bg_stale
            || !runs_equal(&cmds[..len], &slot.prev_cmds[..slot.prev_len])
            || rects[..rlen] != slot.prev_rects[..slot.prev_rect_len]
            || rings[..ring_len] != slot.prev_rings[..slot.prev_ring_len]
            || icons[..ilen] != slot.prev_icons[..slot.prev_icon_len]
            || mini_icons[..milen] != slot.prev_mini_icons[..slot.prev_mini_icon_len]
            || (ilen > 0 && slot.prev_icon_gen != icon_gen)
            || graph != slot.prev_graph;

        slot.curr_cmds[..len].copy_from_slice(&cmds[..len]);
        slot.curr_len = len;
        slot.curr_rects[..rlen].copy_from_slice(&rects[..rlen]);
        slot.curr_rect_len = rlen;
        slot.curr_rings[..ring_len].copy_from_slice(&rings[..ring_len]);
        slot.curr_ring_len = ring_len;
        slot.curr_icons[..ilen].copy_from_slice(&icons[..ilen]);
        slot.curr_icon_len = ilen;
        slot.curr_mini_icons[..milen].copy_from_slice(&mini_icons[..milen]);
        slot.curr_mini_icon_len = milen;
        slot.curr_graph = graph;
        slot.curr_bbox = bbox;

        let max_x = self.disp_w.saturating_sub(w) as i32;
        let max_y = self.disp_h.saturating_sub(h) as i32;
        let (x, y) = if is_top_docked {
            // Flush y = 0 against top screen bezel (NOT floating!).
            let tx = match profile.mini_anchor {
                mini_anchor::TOP_LEFT => 16.min(max_x.max(0)),
                mini_anchor::TOP_RIGHT => max_x.saturating_sub(16).max(0),
                _ => (max_x / 2).max(0),
            };
            (tx, 0)
        } else {
            let is_land = (self.rotation == 1 || self.rotation == 3) || (self.disp_w > self.disp_h);
            let p = profile.pos[idx];
            let (raw_x, raw_y) = if is_land {
                (p.x_land as i32, p.y_land as i32)
            } else {
                (p.x_port as i32, p.y_port as i32)
            };
            (raw_x.clamp(0, max_x.max(0)), raw_y.clamp(0, max_y.max(0)))
        };

        let plan = HudWidgetPlan {
            enabled: true,
            needs_resize,
            needs_redraw: changed,
            skip_screenshot: !profile.show_in_capture,
            w,
            h,
            x,
            y,
        };
        slot.last_plan = plan;
        plan
    }

    /// Renders widget `idx` into locked ping-pong `GraphicBuffer` `dst`
    /// (`slot_idx_flags`: bit 0 = slot `{0, 1}`, bit 8 (`0x100`) = freshly allocated buffer).
    /// Returns CPU render duration in microseconds (0 heap allocations!).
    pub fn render_widget(
        &mut self,
        idx: usize,
        dst: &mut [u8],
        stride_px: usize,
        slot_idx_flags: usize,
    ) -> u32 {
        let force_full = (slot_idx_flags & 0x100) != 0;
        let slot_idx = slot_idx_flags & 1;
        if idx >= WIDGET_COUNT {
            return 0;
        }
        let t0 = thread_cpu_ns();
        let w = self.widgets[idx].w as usize;
        let h = self.widgets[idx].h as usize;
        if w == 0 || h == 0 || stride_px < w || dst.len() < h * stride_px * 4 {
            return 0;
        }

        // 1) Restore full template (first draw/fresh GraphicBuffer/resize/theme) or dirty union bbox.
        let need_full = force_full
            || self.widgets[idx].slot_bg_version[slot_idx] != self.widgets[idx].bg_version;
        if need_full {
            let row_bytes = w * 4;
            let bg = &self.widgets[idx].bg_template;
            for row in 0..h {
                let soff = row * row_bytes;
                let doff = row * stride_px * 4;
                dst[doff..doff + row_bytes].copy_from_slice(&bg[soff..soff + row_bytes]);
            }
            self.widgets[idx].slot_bg_version[slot_idx] = self.widgets[idx].bg_version;
        } else {
            let dirty = self.widgets[idx].slot_bbox[slot_idx].union(&self.widgets[idx].curr_bbox);
            if !dirty.is_empty() {
                let dx = dirty.x0 as usize;
                let dy = dirty.y0 as usize;
                let dw = (dirty.x1 - dirty.x0) as usize;
                let dh = (dirty.y1 - dirty.y0) as usize;
                let bg = &self.widgets[idx].bg_template;
                for row in dy..dy + dh {
                    let soff = (row * w + dx) * 4;
                    let doff = (row * stride_px + dx) * 4;
                    let rb = dw * 4;
                    dst[doff..doff + rb].copy_from_slice(&bg[soff..soff + rb]);
                }
            }
        }

        // 2) Draw auxiliary rectangles (micro-bars, hairline dividers, transport dots).
        let rlen = self.widgets[idx].curr_rect_len;
        for i in 0..rlen {
            let r = self.widgets[idx].curr_rects[i];
            fill_rect_blend(
                dst,
                stride_px,
                w,
                h,
                r.x as i32,
                r.y as i32,
                r.w as i32,
                r.h as i32,
                r.rgba,
            );
        }

        // 2b) Draw circular arc gauges (Scene-style Classic HUD rings).
        let ring_len = self.widgets[idx].curr_ring_len;
        for i in 0..ring_len {
            let rg = self.widgets[idx].curr_rings[i];
            draw_ring_gauge(
                dst,
                stride_px,
                w,
                h,
                rg.cx as i32,
                rg.cy as i32,
                rg.r_outer as i32,
                rg.thickness as i32,
                rg.permille,
                rg.fg,
                rg.track,
            );
        }

        // 3) Draw Unified Network 1-Grafik (stacked Wi-Fi + Mobile Data area + dashed Tx line).
        if self.widgets[idx].curr_graph.active {
            render_unified_net_graph(
                dst,
                stride_px,
                w,
                h,
                &self.widgets[idx].curr_graph,
                &self.palette,
            );
        }

        // 4) Draw cached RGBA app icons scaled cleanly to 18×18 for compact 8-row Processes HUD.
        let ilen = self.widgets[idx].curr_icon_len;
        for i in 0..ilen {
            let ic = self.widgets[idx].curr_icons[i];
            if let Some((_, Some(rgba))) = self.icons.get(ic.uid) {
                blit_rgba_sprite_scaled(
                    dst,
                    stride_px,
                    w,
                    h,
                    ic.x as i32,
                    ic.y as i32,
                    18,
                    18,
                    rgba,
                    ICON_DIM,
                    ICON_DIM,
                );
            }
        }

        // 4b) Draw dynamic stacked micro-icons (Mini HUD & collapsed pills).
        let milen = self.widgets[idx].curr_mini_icon_len;
        for i in 0..milen {
            let mi = self.widgets[idx].curr_mini_icons[i];
            draw_mini_icon(
                dst,
                stride_px,
                w,
                h,
                mi.x as i32,
                mi.y as i32,
                mi.kind,
                mi.level_permille,
                mi.flags,
                mi.phase,
                mi.fg,
                mi.fg2,
            );
        }

        // 5) Blit every glyph command via ARMv9 NEON (or scalar on host).
        let cmds_len = self.widgets[idx].curr_len;
        let palette = self.palette;
        if let Some(atlas) = self.atlas() {
            for i in 0..cmds_len {
                let c = self.widgets[idx].curr_cmds[i];
                if let Some((g, bm)) = atlas.glyph(c.style, c.glyph_id) {
                    if g.w > 0 && g.h > 0 {
                        let gx = c.x as i32 + g.bearing_x as i32;
                        let gy = c.y as i32 - g.bearing_y as i32;
                        let fg = palette[(c.color_idx as usize).min(palette.len() - 1)];
                        blit_alpha8(
                            dst,
                            stride_px,
                            w,
                            h,
                            gx,
                            gy,
                            bm,
                            g.w as usize,
                            g.w as usize,
                            g.h as usize,
                            fg,
                        );
                    }
                }
            }
        }

        let icon_gen = self.icons.generation();
        let wslot = &mut self.widgets[idx];
        wslot.slot_bbox[slot_idx] = wslot.curr_bbox;
        wslot.prev_cmds[..cmds_len].copy_from_slice(&wslot.curr_cmds[..cmds_len]);
        wslot.prev_len = cmds_len;
        wslot.prev_rects[..rlen].copy_from_slice(&wslot.curr_rects[..rlen]);
        wslot.prev_rect_len = rlen;
        wslot.prev_rings[..ring_len].copy_from_slice(&wslot.curr_rings[..ring_len]);
        wslot.prev_ring_len = ring_len;
        wslot.prev_icons[..ilen].copy_from_slice(&wslot.curr_icons[..ilen]);
        wslot.prev_icon_len = ilen;
        wslot.prev_mini_icons[..milen].copy_from_slice(&wslot.curr_mini_icons[..milen]);
        wslot.prev_mini_icon_len = milen;
        wslot.prev_icon_gen = icon_gen;
        wslot.prev_graph = wslot.curr_graph;

        let _ = restore_dirty_rect;

        let t1 = thread_cpu_ns();
        (t1.saturating_sub(t0) / 1_000).min(u32::MAX as u64) as u32
    }
}

// ── Unified 1-Grafik Network Renderer (0 alloc) ─────────────────────────────

fn render_unified_net_graph(
    dst: &mut [u8],
    stride_px: usize,
    dst_w: usize,
    dst_h: usize,
    g: &NetGraphState,
    palette: &[Rgba; 6],
) {
    let gx = g.x as i32;
    let gy = g.y as i32;
    let gw = g.w as i32;
    let gh = g.h as i32;
    if gw < 8 || gh < 8 {
        return;
    }

    let n = (g.count as usize).min(NET_GRAPH_SAMPLES);
    if n < 2 {
        return;
    }

    let max_v = g.max_kbps.max(64) as i64;
    let usable_h = (gh - 6).max(4) as i64;
    let bot_y = gy + gh - 2;

    let wifi_col = palette[COL_PRIMARY as usize];
    let cell_col = palette[COL_TERTIARY as usize];
    let tx_col = palette[COL_AMBER as usize];
    let wifi_fill = [wifi_col[0], wifi_col[1], wifi_col[2], 74];
    let cell_fill = [cell_col[0], cell_col[1], cell_col[2], 74];

    let y_of = |v: u32| -> i32 {
        let clamped = (v as i64).min(max_v);
        bot_y - ((clamped * usable_h) / max_v) as i32
    };
    let x_of = |i: usize| -> i32 {
        gx + ((i as i64 * (gw - 1) as i64) / (NET_GRAPH_SAMPLES - 1) as i64) as i32
    };

    // Align newest sample to the right edge of the graph.
    let start_slot = NET_GRAPH_SAMPLES - n;

    // 1) Non-overlapping vertical stacked area fills.
    for i in 0..n {
        let x0 = x_of(start_slot + i);
        let x1 = if i + 1 < n { x_of(start_slot + i + 1) } else { gx + gw };
        let col_w = (x1 - x0).max(1);
        let wv = g.wifi_rx[i];
        let cv = g.cell_rx[i];
        let y_w = y_of(wv);
        let y_wc = y_of(wv.saturating_add(cv));
        if wv > 0 && bot_y > y_w {
            fill_rect_blend(dst, stride_px, dst_w, dst_h, x0, y_w, col_w, bot_y - y_w, wifi_fill);
        }
        if cv > 0 && y_w > y_wc {
            fill_rect_blend(dst, stride_px, dst_w, dst_h, x0, y_wc, col_w, y_w - y_wc, cell_fill);
        }
    }

    // 2) Crisp 2-px polylines: Wi-Fi (blue), Mobile Data (mint), dashed Upload (amber).
    for i in 1..n {
        let x0 = x_of(start_slot + i - 1);
        let x1 = x_of(start_slot + i);

        if g.wifi_rx[i - 1] > 0 || g.wifi_rx[i] > 0 {
            draw_line_blend(
                dst,
                stride_px,
                dst_w,
                dst_h,
                x0,
                y_of(g.wifi_rx[i - 1]),
                x1,
                y_of(g.wifi_rx[i]),
                wifi_col,
                false,
            );
        }
        if g.cell_rx[i - 1] > 0 || g.cell_rx[i] > 0 {
            draw_line_blend(
                dst,
                stride_px,
                dst_w,
                dst_h,
                x0,
                y_of(g.wifi_rx[i - 1].saturating_add(g.cell_rx[i - 1])),
                x1,
                y_of(g.wifi_rx[i].saturating_add(g.cell_rx[i])),
                cell_col,
                false,
            );
        }
        if g.tx[i - 1] > 0 || g.tx[i] > 0 {
            draw_line_blend(
                dst,
                stride_px,
                dst_w,
                dst_h,
                x0,
                y_of(g.tx[i - 1]),
                x1,
                y_of(g.tx[i]),
                tx_col,
                true,
            );
        }
    }
}

// ── Zero-alloc Glyph Run Builder ────────────────────────────────────────────

struct RunBuilder<'a> {
    atlas: &'a AtlasView<'a>,
    cmds: &'a mut [GlyphCmd; MAX_CMDS],
    len: usize,
    bbox: BBox,
    max_w: u16,
    max_h: u16,
}

impl<'a> RunBuilder<'a> {
    fn new(atlas: &'a AtlasView<'a>, cmds: &'a mut [GlyphCmd; MAX_CMDS], max_w: u32, max_h: u32) -> Self {
        Self {
            atlas,
            cmds,
            len: 0,
            bbox: BBox::empty(),
            max_w: max_w.min(u16::MAX as u32) as u16,
            max_h: max_h.min(u16::MAX as u32) as u16,
        }
    }

    #[inline]
    fn push_id(&mut self, x: &mut i32, baseline_y: i32, style: u8, id: u16, col: u8) {
        let Some((g, _)) = self.atlas.glyph(style, id) else {
            return;
        };
        if g.w > 0 && g.h > 0 && self.len < MAX_CMDS {
            let gx = *x + g.bearing_x as i32;
            let gy = baseline_y - g.bearing_y as i32;
            self.cmds[self.len] = GlyphCmd {
                x: (*x).clamp(i16::MIN as i32, i16::MAX as i32) as i16,
                y: baseline_y.clamp(i16::MIN as i32, i16::MAX as i32) as i16,
                glyph_id: id,
                color_idx: col,
                style,
            };
            self.len += 1;
            self.bbox.include(gx, gy, gx + g.w as i32, gy + g.h as i32, self.max_w, self.max_h);
        }
        *x += g.advance_x as i32;
    }

    #[inline]
    fn push_ascii(&mut self, x: &mut i32, baseline_y: i32, style: u8, s: &[u8], col: u8) {
        for &b in s {
            self.push_id(x, baseline_y, style, AtlasView::ascii_glyph_id(b), col);
        }
    }

    /// Pushes ASCII clipped cleanly to `max_x` with a trailing `…` ellipsis if truncated.
    fn push_ascii_clipped(
        &mut self,
        x: &mut i32,
        max_x: i32,
        baseline_y: i32,
        style: u8,
        s: &[u8],
        col: u8,
    ) {
        let ell_w = self
            .atlas
            .glyph(style, SYM_ELLIPSIS)
            .map(|(g, _)| g.advance_x as i32)
            .unwrap_or(14);
        let full_w = self.atlas.measure_ascii(style, s);
        if *x + full_w <= max_x {
            self.push_ascii(x, baseline_y, style, s, col);
            return;
        }
        let limit = (max_x - ell_w).max(*x);
        for &b in s {
            let id = AtlasView::ascii_glyph_id(b);
            let adv = self.atlas.glyph(style, id).map(|(g, _)| g.advance_x as i32).unwrap_or(0);
            if *x + adv > limit {
                break;
            }
            self.push_id(x, baseline_y, style, id, col);
        }
        self.push_id(x, baseline_y, style, SYM_ELLIPSIS, col);
    }

    #[inline]
    fn push_u32(&mut self, x: &mut i32, baseline_y: i32, style: u8, v: u32, col: u8) {
        let mut buf = [0u8; 12];
        let n = fmt_u32_ascii(v, &mut buf);
        self.push_ascii(x, baseline_y, style, &buf[..n], col);
    }

    fn push_right_aligned_ids(
        &mut self,
        right_x: i32,
        baseline_y: i32,
        style: u8,
        items: &[(u16, u8)],
    ) {
        let mut total_w = 0i32;
        for &(id, _) in items {
            if let Some((g, _)) = self.atlas.glyph(style, id) {
                total_w += g.advance_x as i32;
            }
        }
        let mut x = right_x - total_w;
        for &(id, col) in items {
            self.push_id(&mut x, baseline_y, style, id, col);
        }
    }

    fn push_centered_ids(
        &mut self,
        center_x: i32,
        baseline_y: i32,
        style: u8,
        items: &[(u16, u8)],
    ) {
        let mut total_w = 0i32;
        for &(id, _) in items {
            if let Some((g, _)) = self.atlas.glyph(style, id) {
                total_w += g.advance_x as i32;
            }
        }
        let mut x = center_x - total_w / 2;
        for &(id, col) in items {
            self.push_id(&mut x, baseline_y, style, id, col);
        }
    }
}

/// Small stack buffer to compose a right-aligned or centered mixed-color cell without allocating.
struct CellBuf {
    items: [(u16, u8); 72],
    len: usize,
}

impl CellBuf {
    fn new() -> Self {
        Self { items: [(0, 0); 72], len: 0 }
    }
    #[inline]
    fn id(&mut self, id: u16, col: u8) {
        if self.len < self.items.len() {
            self.items[self.len] = (id, col);
            self.len += 1;
        }
    }
    #[inline]
    fn ascii(&mut self, s: &[u8], col: u8) {
        for &b in s {
            self.id(AtlasView::ascii_glyph_id(b), col);
        }
    }
    #[inline]
    fn u32(&mut self, v: u32, col: u8) {
        let mut b = [0u8; 12];
        let n = fmt_u32_ascii(v, &mut b);
        self.ascii(&b[..n], col);
    }
    #[inline]
    fn deci(&mut self, v: i32, col: u8) {
        let mut b = [0u8; 16];
        let n = fmt_deci_ascii(v, &mut b);
        self.ascii(&b[..n], col);
    }
    #[inline]
    fn slice(&self) -> &[(u16, u8)] {
        &self.items[..self.len]
    }
}

fn push_speed(cell: &mut CellBuf, bps: u32, col: u8) {
    let kbps = bps / 1024;
    if kbps >= 1024 {
        let deci_mb = ((kbps as u64 * 10) / 1024) as i32;
        cell.deci(deci_mb, col);
        cell.ascii(b"M", col);
    } else {
        cell.u32(kbps, col);
        cell.ascii(b"K", col);
    }
}

fn push_size_mb(cell: &mut CellBuf, kb: u32, col: u8) {
    if kb >= 1_048_576 {
        let dgb = ((kb as u64 * 10) / 1_048_576) as i32;
        cell.deci(dgb, col);
        cell.ascii(b"G", col);
    } else {
        cell.u32(kb / 1024, col);
        cell.ascii(b"M", col);
    }
}

// ── Widget 0: Classic (Scene-style horizontal 3-ring strip ↔ smooth morphing vertical+table) ─

#[allow(clippy::too_many_arguments)]
fn layout_classic(
    atlas: &AtlasView<'_>,
    profile: &HudProfile,
    s: &SnapshotCopy,
    palette: &[Rgba; 6],
    expand_t: f32,
    cmds: &mut [GlyphCmd; MAX_CMDS],
    rects: &mut [RectCmd; MAX_RECTS],
    rlen: &mut usize,
    rings: &mut [RingCmd; MAX_RINGS],
    ring_len: &mut usize,
) -> (u32, u32, u32, u32, usize, BBox) {
    let f = profile.fields[WidgetId::Classic as usize];
    let has_fps = f & field::FPS != 0;
    let has_cpu = f & field::CPU != 0;
    let has_gpu = f & field::GPU != 0;
    let has_ram = f & field::RAM != 0;
    let has_net = f & field::NET != 0;
    let has_pwr = f & field::POWER != 0;
    let show_temp = f & field::TEMP != 0;
    let has_bat = (f & field::BATTERY != 0) || show_temp || has_pwr;

    // Count circular gauges (CPU, GPU, Battery) — horizontal strip when collapsed, vertical left column when expanded.
    let mut num_rings = 0i32;
    if has_cpu { num_rings += 1; }
    if has_gpu { num_rings += 1; }
    if has_bat { num_rings += 1; }

    let num_clusters = if has_cpu { (s.num_clusters as usize).min(4) } else { 0 };
    let mut right_rows = 0i32;
    if has_ram { right_rows += 1; }
    if has_cpu && show_temp { right_rows += 1; }
    right_rows += num_clusters as i32;
    if has_gpu { right_rows += 1; }
    if has_fps { right_rows += 1; }
    if has_net { right_rows += 1; }
    if has_pwr { right_rows += 1; }
    if right_rows == 0 {
        right_rows = 1;
    }

    let pad_x = 12i32;
    let pad_y = 12i32;
    // Generous 27 px outer radius with 4 px stroke = 46 px inner diameter (ZERO text overlap!).
    let ring_r = 27i32;
    let ring_thick = 4i32;
    let ring_stride_y = 82i32; // vertical stride when expanded
    let ring_stride_x = 76i32; // horizontal stride when collapsed
    let row_h = (atlas.line_height(STYLE_MICRO) as i32).max(19) + 3;

    let left_col_w = if num_rings > 0 { 76i32 } else { 0 };
    let col_gap = if num_rings > 0 { 14i32 } else { 0 };
    let right_col_w = 184i32;

    // Collapsed: Scene-style horizontal 3-ring strip (`252×96` for 3 rings).
    let collapsed_w = (pad_x * 2 + num_rings.max(1) * ring_stride_x).max(100) as u32;
    let collapsed_h = 96u32;

    // Expanded: Scene-style 2-column card (`298×268`).
    let expanded_w = (pad_x * 2 + left_col_w + col_gap + right_col_w) as u32;
    let left_h = if num_rings > 0 { num_rings * ring_stride_y - 4 } else { 0 };
    let right_h = right_rows * row_h;
    let expanded_h = ((pad_y * 2) + left_h.max(right_h)).max(collapsed_h as i32) as u32;

    let t = expand_t.clamp(0.0, 1.0);
    let settled_collapsed = t <= 0.001;
    let settled_expanded = t >= 0.999;

    let buf_w = if settled_collapsed { collapsed_w } else { expanded_w.max(collapsed_w) };
    let buf_h = if settled_collapsed { collapsed_h } else { expanded_h.max(collapsed_h) };
    let cur_card_w = if settled_collapsed {
        collapsed_w
    } else if settled_expanded {
        expanded_w
    } else {
        (collapsed_w as f32 + (expanded_w as f32 - collapsed_w as f32) * t).round() as u32
    };
    let cur_card_h = if settled_collapsed {
        collapsed_h
    } else if settled_expanded {
        expanded_h
    } else {
        (collapsed_h as f32 + (expanded_h as f32 - collapsed_h as f32) * t).round() as u32
    };

    let mut rb = RunBuilder::new(atlas, cmds, buf_w, buf_h);
    let micro_asc = atlas.ascent(STYLE_MICRO) as i32;
    let track_rgba: Rgba = [255, 255, 255, 36];

    // ── Circular gauges: smoothly morph from horizontal row (t=0) → vertical left column (t=1)! ──
    if num_rings > 0 {
        let mut ring_idx = 0i32;
        let ring_pos = |i: i32| -> (i32, i32) {
            let col_cx = pad_x + ring_stride_x / 2 + i * ring_stride_x;
            let col_cy = 10 + ring_r + 2; // 39 px
            let exp_cx = pad_x + left_col_w / 2;
            let exp_cy = pad_y + ring_r + 2 + i * ring_stride_y;
            let cx = (col_cx as f32 + (exp_cx - col_cx) as f32 * t).round() as i32;
            let cy = (col_cy as f32 + (exp_cy - col_cy) as f32 * t).round() as i32;
            (cx, cy)
        };

        if has_cpu && *ring_len < MAX_RINGS {
            let (cx, cy) = ring_pos(ring_idx);
            ring_idx += 1;
            let cpu_col = if s.cpu.total_permille >= 850 || s.thermal.cpu_deci_c >= HOT_SOC_DECI_C {
                palette[COL_ERROR as usize]
            } else {
                palette[COL_PRIMARY as usize]
            };
            rings[*ring_len] = RingCmd {
                cx: cx as i16,
                cy: cy as i16,
                r_outer: ring_r as u16,
                thickness: ring_thick as u16,
                permille: s.cpu.total_permille.min(1000),
                fg: cpu_col,
                track: track_rgba,
            };
            *ring_len += 1;

            let mut lbl = CellBuf::new();
            lbl.ascii(b"CPU", COL_ON_SURFACE);
            rb.push_centered_ids(cx, cy + (micro_asc / 2) - 1, STYLE_MICRO, lbl.slice());

            let mut sub = CellBuf::new();
            let mhz = (s.cpu.max_freq_khz / 1000).min(9999);
            sub.u32(mhz, COL_ON_SURFACE);
            sub.ascii(b"M", COL_VARIANT);
            rb.push_centered_ids(cx, cy + ring_r + micro_asc + 3, STYLE_MICRO, sub.slice());
        }

        if has_gpu && *ring_len < MAX_RINGS {
            let (cx, cy) = ring_pos(ring_idx);
            ring_idx += 1;
            let gpu_col = if s.gpu.busy_permille >= 850 || s.thermal.gpu_deci_c >= HOT_SOC_DECI_C {
                palette[COL_ERROR as usize]
            } else {
                palette[COL_PRIMARY as usize]
            };
            rings[*ring_len] = RingCmd {
                cx: cx as i16,
                cy: cy as i16,
                r_outer: ring_r as u16,
                thickness: ring_thick as u16,
                permille: s.gpu.busy_permille.min(1000),
                fg: gpu_col,
                track: track_rgba,
            };
            *ring_len += 1;

            let mut lbl = CellBuf::new();
            lbl.ascii(b"GPU", COL_ON_SURFACE);
            rb.push_centered_ids(cx, cy + (micro_asc / 2) - 1, STYLE_MICRO, lbl.slice());

            let mhz = if s.gpu.avg_mhz > 0 { s.gpu.avg_mhz } else { s.gpu.cur_mhz };
            let mut sub = CellBuf::new();
            sub.u32(mhz as u32, COL_ON_SURFACE);
            sub.ascii(b"M", COL_VARIANT);
            rb.push_centered_ids(cx, cy + ring_r + micro_asc + 3, STYLE_MICRO, sub.slice());
        }

        if has_bat && *ring_len < MAX_RINGS {
            let (cx, cy) = ring_pos(ring_idx);
            let cap = (s.power.capacity_pct as u16).min(100);
            let bat_col = if cap <= 15 || s.thermal.bat_deci_c >= HOT_BAT_DECI_C {
                palette[COL_ERROR as usize]
            } else {
                palette[COL_TERTIARY as usize]
            };
            rings[*ring_len] = RingCmd {
                cx: cx as i16,
                cy: cy as i16,
                r_outer: ring_r as u16,
                thickness: ring_thick as u16,
                permille: cap * 10,
                fg: bat_col,
                track: track_rgba,
            };
            *ring_len += 1;

            // Clean centered battery number inside 46px inner circle (zero ring collision!).
            let mut lbl = CellBuf::new();
            lbl.u32(cap as u32, COL_ON_SURFACE);
            if cap < 100 {
                lbl.ascii(b"%", COL_VARIANT);
            }
            rb.push_centered_ids(cx, cy + (micro_asc / 2) - 1, STYLE_MICRO, lbl.slice());

            let mut sub = CellBuf::new();
            let bcol = if s.thermal.bat_deci_c >= HOT_BAT_DECI_C { COL_ERROR } else { COL_ON_SURFACE };
            sub.deci(s.thermal.bat_deci_c.max(0) as i32, bcol);
            sub.id(SYM_DEGREE, bcol);
            rb.push_centered_ids(cx, cy + ring_r + micro_asc + 3, STYLE_MICRO, sub.slice());
        }
    }

    if settled_collapsed {
        // Subtle 24×2 expand grip cue centered at bottom edge of horizontal 3-ring strip.
        if *rlen < MAX_RECTS {
            rects[*rlen] = RectCmd {
                x: ((collapsed_w as i32 - 24) / 2) as i16,
                y: (collapsed_h as i32 - 5) as i16,
                w: 24,
                h: 2,
                rgba: [255, 255, 255, 54],
            };
            *rlen += 1;
        }
        return (buf_w, buf_h, cur_card_w, cur_card_h, rb.len, rb.bbox);
    }

    // Subtle 1px vertical hairline divider separating the 3-ring column & detail table.
    if num_rings > 0 && t >= 0.45 && *rlen < MAX_RECTS {
        let div_x = pad_x + left_col_w + (col_gap / 2);
        let div_h = (cur_card_h as i32 - pad_y * 2).max(0) as u16;
        let div_a = (36.0 * ((t - 0.45) / 0.55).clamp(0.0, 1.0)).round() as u8;
        if div_a > 2 && div_h > 4 {
            rects[*rlen] = RectCmd {
                x: div_x as i16,
                y: pad_y as i16,
                w: 1,
                h: div_h,
                rgba: [255, 255, 255, div_a],
            };
            *rlen += 1;
        }
    }

    // ── Right column: Scene-style dense `#`-prefixed micro telemetry rows ───
    // Reveal smoothly once the card morphs past 50% so rows never collide with gliding rings.
    if t >= 0.50 {
        let slide_dx = -((1.0 - t) * 20.0).round() as i32;
        let rx = pad_x + left_col_w + col_gap + slide_dx;
        let clip_right = (cur_card_w as i32 - pad_x).min(expanded_w as i32 - pad_x);
        let right_x = (expanded_w as i32 - pad_x + slide_dx).min(clip_right);
        let clip_bottom = cur_card_h as i32 - 6;
        let mut y = pad_y;

        if has_ram && right_x > rx + 40 && y + row_h <= clip_bottom {
            let base = y + micro_asc;
            let mut lx = rx;
            rb.push_ascii(&mut lx, base, STYLE_MICRO, b"#RAM", COL_VARIANT);
            let mut c = CellBuf::new();
            c.u32((s.mem.used_permille as u32 + 5) / 10, COL_ON_SURFACE);
            c.ascii(b"% ", COL_VARIANT);
            let used_dgb = ((s.mem.used_kb as u64 * 10) / 1_048_576) as i32;
            c.deci(used_dgb, COL_ON_SURFACE);
            c.ascii(b"G", COL_VARIANT);
            rb.push_right_aligned_ids(right_x, base, STYLE_MICRO, c.slice());
            y += row_h;
        }

        if has_cpu && show_temp && right_x > rx + 40 && y + row_h <= clip_bottom {
            let base = y + micro_asc;
            let mut lx = rx;
            rb.push_ascii(&mut lx, base, STYLE_MICRO, b"#CPU", COL_VARIANT);
            let tcol = if s.thermal.cpu_deci_c >= HOT_SOC_DECI_C { COL_ERROR } else { COL_ON_SURFACE };
            let mut c = CellBuf::new();
            c.deci(s.thermal.cpu_deci_c.max(0) as i32, tcol);
            c.id(SYM_DEGREE, tcol);
            c.ascii(b"C", COL_VARIANT);
            rb.push_right_aligned_ids(right_x, base, STYLE_MICRO, c.slice());
            y += row_h;
        }

        // Per-cluster compact rows with live thermal/load color tinting (`#0~1`, `#2~4`, `#5~6`, `#7`)
        for ci in 0..num_clusters {
            if right_x <= rx + 40 || y + row_h > clip_bottom {
                break;
            }
            let cl = s.cpu.clusters[ci];
            let base = y + micro_asc;
            let mut lx = rx;
            let mut lbl = CellBuf::new();
            lbl.ascii(b"#", COL_VARIANT);
            if cl.cpu_mask != 0 {
                let lo = cl.cpu_mask.trailing_zeros();
                let hi = 31 - cl.cpu_mask.leading_zeros();
                lbl.u32(lo, COL_VARIANT);
                if hi > lo {
                    lbl.ascii(b"~", COL_VARIANT);
                    lbl.u32(hi, COL_VARIANT);
                }
            } else {
                lbl.u32(ci as u32, COL_VARIANT);
            }
            for &(id, col) in lbl.slice() {
                rb.push_id(&mut lx, base, STYLE_MICRO, id, col);
            }

            let mut c = CellBuf::new();
            let mhz = cl.cur_khz / 1000;
            let util = (cl.util_permille as u32 + 5) / 10;
            let ucol = if util >= 90 {
                COL_ERROR
            } else if util >= 70 {
                COL_AMBER
            } else {
                COL_ON_SURFACE
            };
            c.u32(mhz, COL_ON_SURFACE);
            c.ascii(b"M ", COL_VARIANT);
            c.u32(util, ucol);
            c.ascii(b"%", COL_VARIANT);
            rb.push_right_aligned_ids(right_x, base, STYLE_MICRO, c.slice());
            y += row_h;
        }

        if has_gpu && right_x > rx + 40 && y + row_h <= clip_bottom {
            let base = y + micro_asc;
            let mut lx = rx;
            rb.push_ascii(&mut lx, base, STYLE_MICRO, b"#GPU", COL_VARIANT);
            let mut c = CellBuf::new();
            let gpct = (s.gpu.busy_permille as u32 + 5) / 10;
            let gcol = if gpct >= 90 { COL_ERROR } else if gpct >= 70 { COL_AMBER } else { COL_ON_SURFACE };
            c.u32(gpct, gcol);
            c.ascii(b"%", COL_VARIANT);
            if show_temp {
                let tcol = if s.thermal.gpu_deci_c >= HOT_SOC_DECI_C { COL_ERROR } else { COL_ON_SURFACE };
                c.ascii(b" ", COL_VARIANT);
                c.deci(s.thermal.gpu_deci_c.max(0) as i32, tcol);
                c.id(SYM_DEGREE, tcol);
            }
            rb.push_right_aligned_ids(right_x, base, STYLE_MICRO, c.slice());
            y += row_h;
        }

        if has_fps && right_x > rx + 40 && y + row_h <= clip_bottom {
            let base = y + micro_asc;
            let mut lx = rx;
            rb.push_ascii(&mut lx, base, STYLE_MICRO, b"#FPS", COL_VARIANT);
            let mut c = CellBuf::new();
            let fps_deci = ((s.fps.current_x100 as u32 + 5) / 10) as i32;
            c.deci(fps_deci, COL_PRIMARY);
            rb.push_right_aligned_ids(right_x, base, STYLE_MICRO, c.slice());
            y += row_h;
        }

        if has_net && right_x > rx + 40 && y + row_h <= clip_bottom {
            let base = y + micro_asc;
            let mut lx = rx;
            rb.push_ascii(&mut lx, base, STYLE_MICRO, b"#NET", COL_VARIANT);
            let mut c = CellBuf::new();
            c.id(SYM_DOWN, COL_PRIMARY);
            push_speed(&mut c, s.net.rx_bps, COL_ON_SURFACE);
            c.ascii(b" ", COL_ON_SURFACE);
            c.id(SYM_UP, COL_AMBER);
            push_speed(&mut c, s.net.tx_bps, COL_ON_SURFACE);
            rb.push_right_aligned_ids(right_x, base, STYLE_MICRO, c.slice());
            y += row_h;
        }

        if has_pwr && right_x > rx + 40 && y + row_h <= clip_bottom {
            let base = y + micro_asc;
            let mut lx = rx;
            rb.push_ascii(&mut lx, base, STYLE_MICRO, b"#PWR", COL_VARIANT);
            let mut c = CellBuf::new();
            let deci_w = ((s.power.power_mw + 50) / 100) as i32;
            c.deci(deci_w, COL_ON_SURFACE);
            c.ascii(b"W", COL_VARIANT);
            rb.push_right_aligned_ids(right_x, base, STYLE_MICRO, c.slice());
        }
    }

    (buf_w, buf_h, cur_card_w, cur_card_h, rb.len, rb.bbox)
}

// ── Collapsed Pill (Minimized floating HUDs: Classic / Processes / Temp / Network) ──

#[allow(clippy::too_many_arguments)]
fn layout_collapsed_pill(
    wid: WidgetId,
    atlas: &AtlasView<'_>,
    profile: &HudProfile,
    s: &SnapshotCopy,
    icon_cache: &IconCache,
    palette: &[Rgba; 6],
    cmds: &mut [GlyphCmd; MAX_CMDS],
    mini_icons: &mut [MiniIconCmd; MAX_MINI_ICONS],
    milen: &mut usize,
) -> (u32, u32, usize, BBox) {
    let h = 44u32;
    let base = 28i32;
    let icon_y = ((h as i32 - 16) / 2) as i16;
    let phase = ((s.tick_boottime_ns / 250_000_000) & 3) as u8;
    let p_col = palette[COL_PRIMARY as usize];
    let t_col = palette[COL_TERTIARY as usize];
    let e_col = palette[COL_ERROR as usize];
    let a_col = palette[COL_AMBER as usize];

    let mut cell = CellBuf::new();
    let icon_kind: MiniIconKind;
    let icon_lvl: u16;
    let icon_flags: u8;
    let icon_fg: Rgba;
    let icon_fg2: Rgba = a_col;

    match wid {
        WidgetId::Classic => {
            let f = profile.fields[WidgetId::Classic as usize];
            if f & field::FPS != 0 {
                let fps = (s.fps.current_x100 as u32 + 50) / 100;
                let target = s.display.refresh_hz.max(60) as u32;
                icon_kind = MiniIconKind::Fps;
                icon_lvl = ((fps * 1000) / target).min(1000) as u16;
                icon_flags = 0;
                icon_fg = if fps * 100 >= target * 85 {
                    p_col
                } else if fps * 100 >= target * 60 {
                    a_col
                } else {
                    e_col
                };
                cell.u32(fps, COL_PRIMARY);
                if f & field::TEMP != 0 {
                    cell.ascii(b" ", COL_VARIANT);
                    let tc = if s.thermal.cpu_deci_c >= HOT_SOC_DECI_C { COL_ERROR } else { COL_ON_SURFACE };
                    cell.u32(((s.thermal.cpu_deci_c.max(0) as u32) + 5) / 10, tc);
                    cell.id(SYM_DEGREE, tc);
                }
            } else {
                icon_kind = MiniIconKind::Cpu;
                icon_lvl = s.cpu.total_permille;
                icon_flags = 0;
                icon_fg = p_col;
                cell.u32((s.cpu.total_permille as u32 + 5) / 10, COL_ON_SURFACE);
                cell.ascii(b"%", COL_VARIANT);
            }
        }
        WidgetId::Processes => {
            icon_kind = MiniIconKind::Cpu;
            icon_lvl = s.cpu.total_permille;
            icon_flags = 0;
            icon_fg = if s.cpu.total_permille >= 750 { e_col } else { p_col };
            let count = (s.procs.count as usize).min(s.procs.rows.len());
            if count > 0 {
                let r = &s.procs.rows[0];
                let mut short_buf = [0u8; 32];
                let raw = s.procs.name_of(r);
                let cached = if r.is_system != 2 { icon_cache.label_of(r.uid) } else { None };
                let name = match cached {
                    Some(l) if !l.is_empty() => l,
                    _ => shorten_proc_name(raw, &mut short_buf),
                };
                let nlen = name.len().min(10);
                cell.ascii(&name[..nlen], COL_ON_SURFACE);
                cell.ascii(b" ", COL_VARIANT);
                cell.deci(r.cpu_permille as i32, COL_PRIMARY);
                cell.ascii(b"%", COL_VARIANT);
            } else {
                cell.u32((s.cpu.total_permille as u32 + 5) / 10, COL_ON_SURFACE);
                cell.ascii(b"%", COL_VARIANT);
            }
        }
        WidgetId::Temp => {
            let tc = s.thermal.cpu_deci_c.max(0);
            icon_kind = MiniIconKind::Temp;
            icon_lvl = (((tc - 250).max(0) as u32 * 1000) / 600).min(1000) as u16;
            icon_flags = 0;
            icon_fg = if tc >= HOT_SOC_DECI_C { e_col } else if tc >= 550 { a_col } else { p_col };
            cell.u32((tc as u32 + 5) / 10, if tc >= HOT_SOC_DECI_C { COL_ERROR } else { COL_ON_SURFACE });
            cell.id(SYM_DEGREE, COL_VARIANT);
        }
        _ => {
            // Network collapsed pill
            let rx_on = s.net.rx_bps >= 1024;
            let tx_on = s.net.tx_bps >= 1024;
            icon_kind = MiniIconKind::Net;
            icon_lvl = 500;
            icon_flags = (rx_on as u8) | ((tx_on as u8) << 1);
            icon_fg = if (s.net.link_type & LINK_CELL) != 0 && (s.net.link_type & LINK_WIFI) == 0 {
                t_col
            } else {
                p_col
            };
            push_speed(&mut cell, s.net.rx_bps, COL_ON_SURFACE);
            if s.net.tcp_rtt_us > 0 {
                cell.ascii(b" ", COL_VARIANT);
                cell.u32((s.net.tcp_rtt_us + 500) / 1000, COL_PRIMARY);
                cell.ascii(b"ms", COL_VARIANT);
            }
        }
    }

    let mut text_w = 0i32;
    for &(id, _) in cell.slice() {
        if let Some((g, _)) = atlas.glyph(STYLE_MICRO, id) {
            text_w += g.advance_x as i32;
        }
    }
    let plus_w = atlas.glyph(STYLE_MICRO, b'+' as u16).map(|(g, _)| g.advance_x as i32).unwrap_or(10);
    let raw_w = (12 + 16 + 6 + text_w + 8 + plus_w + 12).max(96) as u32;
    let w = (((raw_w + 15) / 16) * 16).clamp(96, 260);

    let mut rb = RunBuilder::new(atlas, cmds, w, h);
    let mut x = 12i32;
    if *milen < MAX_MINI_ICONS {
        mini_icons[*milen] = MiniIconCmd {
            x: x as i16,
            y: icon_y,
            kind: icon_kind,
            level_permille: icon_lvl,
            flags: icon_flags,
            phase,
            fg: icon_fg,
            fg2: icon_fg2,
        };
        *milen += 1;
    }
    x += 22;
    for &(id, col) in cell.slice() {
        rb.push_id(&mut x, base, STYLE_MICRO, id, col);
    }
    let mut px = w as i32 - 12 - plus_w;
    rb.push_ascii(&mut px, base, STYLE_MICRO, b"+", COL_VARIANT);

    (w, h, rb.len, rb.bbox)
}

// ── Widget 1: Ultra-Compact Icon-Only Dynamic Top-Docked Mini Bar (y = 0) ───

#[allow(clippy::too_many_arguments)]
fn layout_mini(
    atlas: &AtlasView<'_>,
    profile: &HudProfile,
    s: &SnapshotCopy,
    palette: &[Rgba; 6],
    cmds: &mut [GlyphCmd; MAX_CMDS],
    rects: &mut [RectCmd; MAX_RECTS],
    rlen: &mut usize,
    mini_icons: &mut [MiniIconCmd; MAX_MINI_ICONS],
    milen: &mut usize,
) -> (u32, u32, usize, BBox) {
    let f = profile.fields[WidgetId::Mini as usize];
    let pad_x = 14i32;
    // Sleek 36 px bezel-hugging bar with dynamic stacked 16×16 micro-icons (0 text labels!).
    let h = 36u32;
    let base = 24i32;
    let icon_y = ((h as i32 - 16) / 2) as i16;
    let phase = ((s.tick_boottime_ns / 250_000_000) & 3) as u8;

    let p_col = palette[COL_PRIMARY as usize];
    let t_col = palette[COL_TERTIARY as usize];
    let e_col = palette[COL_ERROR as usize];
    let a_col = palette[COL_AMBER as usize];

    struct MiniItem {
        kind: MiniIconKind,
        icon_w: i32,
        lvl: u16,
        flags: u8,
        fg: Rgba,
        fg2: Rgba,
        cell: CellBuf,
        val_w: i32,
    }

    let mut items: [Option<MiniItem>; 8] = [None, None, None, None, None, None, None, None];
    let mut n = 0usize;

    let measure = |cell: &CellBuf| -> i32 {
        let mut tw = 0i32;
        for &(id, _) in cell.slice() {
            if let Some((g, _)) = atlas.glyph(STYLE_MICRO, id) {
                tw += g.advance_x as i32;
            }
        }
        tw
    };

    if f & field::FPS != 0 && n < 8 {
        let fps = (s.fps.current_x100 as u32 + 50) / 100;
        let target = s.display.refresh_hz.max(60) as u32;
        let lvl = ((fps * 1000) / target).min(1000) as u16;
        let fg = if fps * 100 >= target * 85 {
            p_col
        } else if fps * 100 >= target * 60 {
            a_col
        } else {
            e_col
        };
        let mut cell = CellBuf::new();
        cell.u32(fps, COL_PRIMARY);
        let val_w = measure(&cell);
        items[n] = Some(MiniItem { kind: MiniIconKind::Fps, icon_w: 16, lvl, flags: 0, fg, fg2: a_col, cell, val_w });
        n += 1;
    }
    if f & field::CPU != 0 && n < 8 {
        let pct = (s.cpu.total_permille as u32 + 5) / 10;
        let fg = if s.cpu.total_permille >= 800 {
            e_col
        } else if s.cpu.total_permille >= 550 {
            a_col
        } else {
            p_col
        };
        let mut cell = CellBuf::new();
        cell.u32(pct, COL_ON_SURFACE);
        cell.ascii(b"%", COL_VARIANT);
        let val_w = measure(&cell);
        items[n] = Some(MiniItem { kind: MiniIconKind::Cpu, icon_w: 16, lvl: s.cpu.total_permille, flags: 0, fg, fg2: a_col, cell, val_w });
        n += 1;
    }
    if f & field::GPU != 0 && n < 8 {
        let pct = (s.gpu.busy_permille as u32 + 5) / 10;
        let fg = if s.gpu.busy_permille >= 850 {
            e_col
        } else if s.gpu.busy_permille >= 600 {
            a_col
        } else {
            t_col
        };
        let mut cell = CellBuf::new();
        cell.u32(pct, COL_ON_SURFACE);
        cell.ascii(b"%", COL_VARIANT);
        let val_w = measure(&cell);
        items[n] = Some(MiniItem { kind: MiniIconKind::Gpu, icon_w: 16, lvl: s.gpu.busy_permille, flags: 0, fg, fg2: a_col, cell, val_w });
        n += 1;
    }
    if f & field::TEMP != 0 && n < 8 {
        let tc = s.thermal.cpu_deci_c.max(0);
        let lvl = (((tc - 250).max(0) as u32 * 1000) / 600).min(1000) as u16;
        let fg = if tc >= HOT_SOC_DECI_C { e_col } else if tc >= 550 { a_col } else { p_col };
        let tcol = if tc >= HOT_SOC_DECI_C { COL_ERROR } else { COL_ON_SURFACE };
        let mut cell = CellBuf::new();
        cell.u32((tc as u32 + 5) / 10, tcol);
        cell.id(SYM_DEGREE, tcol);
        let val_w = measure(&cell);
        items[n] = Some(MiniItem { kind: MiniIconKind::Temp, icon_w: 16, lvl, flags: 0, fg, fg2: a_col, cell, val_w });
        n += 1;
    }
    if f & field::POWER != 0 && n < 8 {
        let chg = s.power.charging != 0;
        let fg = if chg { t_col } else { a_col };
        let mut cell = CellBuf::new();
        cell.deci(((s.power.power_mw + 50) / 100) as i32, COL_ON_SURFACE);
        let val_w = measure(&cell);
        items[n] = Some(MiniItem { kind: MiniIconKind::Power, icon_w: 16, lvl: 1000, flags: chg as u8, fg, fg2: a_col, cell, val_w });
        n += 1;
    }
    if f & field::RAM != 0 && n < 8 {
        let tot = s.mem.total_kb.max(1) as u64;
        let lvl = ((s.mem.used_kb as u64 * 1000) / tot).min(1000) as u16;
        let used_dgb = ((s.mem.used_kb as u64 * 10) / 1_048_576) as i32;
        let fg = if lvl >= 850 { e_col } else { p_col };
        let mut cell = CellBuf::new();
        cell.deci(used_dgb, COL_ON_SURFACE);
        cell.ascii(b"G", COL_VARIANT);
        let val_w = measure(&cell);
        items[n] = Some(MiniItem { kind: MiniIconKind::Ram, icon_w: 16, lvl, flags: 0, fg, fg2: a_col, cell, val_w });
        n += 1;
    }
    if f & field::NET != 0 && n < 8 {
        let rx_on = s.net.rx_bps >= 1024;
        let tx_on = s.net.tx_bps >= 1024;
        let fg = if (s.net.link_type & LINK_CELL) != 0 && (s.net.link_type & LINK_WIFI) == 0 {
            t_col
        } else {
            p_col
        };
        let mut cell = CellBuf::new();
        let peak_bps = s.net.rx_bps.max(s.net.tx_bps);
        push_speed(&mut cell, peak_bps, COL_ON_SURFACE);
        let val_w = measure(&cell);
        items[n] = Some(MiniItem {
            kind: MiniIconKind::Net,
            icon_w: 16,
            lvl: 500,
            flags: (rx_on as u8) | ((tx_on as u8) << 1),
            fg,
            fg2: a_col,
            cell,
            val_w,
        });
        n += 1;
    }
    if f & field::BATTERY != 0 && n < 8 {
        let pct = s.power.capacity_pct.min(100) as u16;
        let chg = s.power.charging != 0;
        let fg = if chg {
            t_col
        } else if pct <= 20 {
            e_col
        } else {
            p_col
        };
        let mut cell = CellBuf::new();
        cell.u32(pct as u32, if chg { COL_TERTIARY } else { COL_ON_SURFACE });
        cell.ascii(b"%", COL_VARIANT);
        let val_w = measure(&cell);
        items[n] = Some(MiniItem {
            kind: MiniIconKind::Battery,
            icon_w: 18,
            lvl: pct * 10,
            flags: chg as u8,
            fg,
            fg2: a_col,
            cell,
            val_w,
        });
        n += 1;
    }

    let icon_gap = 4i32;
    let sep_gap = 13i32; // 6px + 1px hairline + 6px
    let mut content_w = 0i32;
    for i in 0..n {
        if let Some(ref it) = items[i] {
            if i > 0 {
                content_w += sep_gap;
            }
            content_w += it.icon_w + icon_gap + it.val_w;
        }
    }

    let raw_w = (content_w + pad_x * 2).max(88) as u32;
    let w = (((raw_w + 23) / 24) * 24).clamp(96, 820);

    let mut rb = RunBuilder::new(atlas, cmds, w, h);
    let mut x = ((w as i32 - content_w) / 2).max(pad_x / 2);

    for i in 0..n {
        let Some(ref it) = items[i] else { continue };
        if i > 0 {
            if *rlen < MAX_RECTS {
                rects[*rlen] = RectCmd {
                    x: (x + 6) as i16,
                    y: 11,
                    w: 1,
                    h: 14,
                    rgba: [255, 255, 255, 36],
                };
                *rlen += 1;
            }
            x += sep_gap;
        }
        if *milen < MAX_MINI_ICONS {
            mini_icons[*milen] = MiniIconCmd {
                x: x as i16,
                y: icon_y,
                kind: it.kind,
                level_permille: it.lvl,
                flags: it.flags,
                phase,
                fg: it.fg,
                fg2: it.fg2,
            };
            *milen += 1;
        }
        x += it.icon_w + icon_gap;
        for &(id, col) in it.cell.slice() {
            rb.push_id(&mut x, base, STYLE_MICRO, id, col);
        }
    }

    (w, h, rb.len, rb.bbox)
}

// ── Widget 2: Compact Profiler-Grade Processes / Threads Monitor ────────────

fn ascii_cmp_ci(a: &[u8], b: &[u8]) -> core::cmp::Ordering {
    let n = a.len().min(b.len());
    for i in 0..n {
        let ca = a[i].to_ascii_lowercase();
        let cb = b[i].to_ascii_lowercase();
        if ca != cb {
            return ca.cmp(&cb);
        }
    }
    a.len().cmp(&b.len())
}

#[allow(clippy::too_many_arguments)]
fn layout_processes(
    atlas: &AtlasView<'_>,
    profile: &HudProfile,
    s: &SnapshotCopy,
    icon_cache: &IconCache,
    palette: &[Rgba; 6],
    expand_t: f32,
    cmds: &mut [GlyphCmd; MAX_CMDS],
    rects: &mut [RectCmd; MAX_RECTS],
    rlen: &mut usize,
    icons: &mut [IconCmd; MAX_ICONS],
    ilen: &mut usize,
    mini_icons: &mut [MiniIconCmd; MAX_MINI_ICONS],
    milen: &mut usize,
) -> (u32, u32, u32, u32, usize, BBox) {
    let f = profile.fields[WidgetId::Processes as usize];
    let show_threads = f & field::THREADS != 0;
    let show_sys = f & field::SYSTEM_PROCS != 0;
    let sort_col = profile.proc_sort & 0x03; // 0=CPU, 1=RAM/CORE, 2=NAME
    let sort_asc = (profile.proc_sort & 0x04) != 0;

    let collapsed_w = 228u32;
    let collapsed_h = 44u32;
    let expanded_w = 304u32;
    let expanded_h = 244u32;

    let t = expand_t.clamp(0.0, 1.0);
    let settled_collapsed = t <= 0.001;
    let settled_expanded = t >= 0.999;

    let buf_w = if settled_collapsed { collapsed_w } else { expanded_w };
    let buf_h = if settled_collapsed { collapsed_h } else { expanded_h };
    let cur_card_w = if settled_collapsed {
        collapsed_w
    } else if settled_expanded {
        expanded_w
    } else {
        (collapsed_w as f32 + (expanded_w as f32 - collapsed_w as f32) * t).round() as u32
    };
    let cur_card_h = if settled_collapsed {
        collapsed_h
    } else if settled_expanded {
        expanded_h
    } else {
        (collapsed_h as f32 + (expanded_h as f32 - collapsed_h as f32) * t).round() as u32
    };

    // 1) Collect matching rows and sort in-place (zero alloc, <= 32 rows).
    let mut picked = [0usize; 32];
    let mut total = 0usize;
    let count = (s.procs.count as usize).min(s.procs.rows.len());
    for i in 0..count {
        if total >= picked.len() {
            break;
        }
        let r = &s.procs.rows[i];
        if show_threads || show_sys || r.is_system == 0 {
            picked[total] = i;
            total += 1;
        }
    }

    for i in 1..total {
        let key_idx = picked[i];
        let mut j = i;
        while j > 0 {
            let a = &s.procs.rows[picked[j - 1]];
            let b = &s.procs.rows[key_idx];
            let ord = match sort_col {
                1 => {
                    if show_threads {
                        let ca = if a.last_cpu == 0xFF { -1i16 } else { a.last_cpu as i16 };
                        let cb = if b.last_cpu == 0xFF { -1i16 } else { b.last_cpu as i16 };
                        ca.cmp(&cb).then_with(|| a.cpu_permille.cmp(&b.cpu_permille))
                    } else {
                        a.mem_kb.cmp(&b.mem_kb).then_with(|| a.cpu_permille.cmp(&b.cpu_permille))
                    }
                }
                2 => {
                    let mut ba = [0u8; 32];
                    let mut bb = [0u8; 32];
                    let na = if a.is_system != 2 {
                        icon_cache
                            .label_of(a.uid)
                            .filter(|l| !l.is_empty())
                            .unwrap_or_else(|| shorten_proc_name(s.procs.name_of(a), &mut ba))
                    } else {
                        s.procs.name_of(a)
                    };
                    let nb = if b.is_system != 2 {
                        icon_cache
                            .label_of(b.uid)
                            .filter(|l| !l.is_empty())
                            .unwrap_or_else(|| shorten_proc_name(s.procs.name_of(b), &mut bb))
                    } else {
                        s.procs.name_of(b)
                    };
                    ascii_cmp_ci(na, nb)
                }
                _ => a.cpu_permille.cmp(&b.cpu_permille).then_with(|| a.mem_kb.cmp(&b.mem_kb)),
            };
            let should_swap = if sort_asc {
                ord == core::cmp::Ordering::Greater
            } else {
                ord == core::cmp::Ordering::Less
            };
            if should_swap {
                picked[j] = picked[j - 1];
                j -= 1;
            } else {
                break;
            }
        }
        picked[j] = key_idx;
    }

    let p_col = palette[COL_PRIMARY as usize];
    let t_col = palette[COL_TERTIARY as usize];
    let a_col = palette[COL_AMBER as usize];
    let e_col = palette[COL_ERROR as usize];
    let phase = ((s.tick_boottime_ns / 250_000_000) & 3) as u8;
    let asc = atlas.ascent(STYLE_MICRO) as i32;

    let mut rb = RunBuilder::new(atlas, cmds, buf_w, buf_h);

    // ── Collapsed State (`228×44` sleek pill showing top sorted process/thread + live %) ──
    if settled_collapsed {
        let base = 28i32;
        if *milen < MAX_MINI_ICONS {
            let fg = if s.cpu.total_permille >= 800 {
                e_col
            } else if s.cpu.total_permille >= 550 {
                a_col
            } else {
                p_col
            };
            mini_icons[*milen] = MiniIconCmd {
                x: 12,
                y: 14,
                kind: MiniIconKind::Cpu,
                level_permille: s.cpu.total_permille,
                flags: 0,
                phase,
                fg,
                fg2: a_col,
            };
            *milen += 1;
        }
        let mut x = 34i32;
        if total > 0 {
            let r = &s.procs.rows[picked[0]];
            let mut sb = [0u8; 32];
            let lbl = if r.is_system != 2 {
                icon_cache
                    .label_of(r.uid)
                    .filter(|l| !l.is_empty())
                    .unwrap_or_else(|| shorten_proc_name(s.procs.name_of(r), &mut sb))
            } else {
                s.procs.name_of(r)
            };
            rb.push_ascii_clipped(&mut x, 146, base, STYLE_MICRO, lbl, COL_ON_SURFACE);
            let mut c = CellBuf::new();
            let pcol = if r.cpu_permille >= 500 {
                COL_ERROR
            } else if r.cpu_permille >= 250 {
                COL_AMBER
            } else {
                COL_PRIMARY
            };
            c.deci(r.cpu_permille as i32, pcol);
            c.ascii(b"%", COL_VARIANT);
            rb.push_right_aligned_ids(204, base, STYLE_MICRO, c.slice());
        } else {
            rb.push_ascii(&mut x, base, STYLE_MICRO, b"PROC", COL_VARIANT);
        }
        let mut px = 212i32;
        rb.push_ascii(&mut px, base, STYLE_MICRO, b"+", COL_VARIANT);
        return (buf_w, buf_h, cur_card_w, cur_card_h, rb.len, rb.bbox);
    }

    // ── Expanded / Morphing State (`304×244`, 8-row Processes or 7-row Thread Profiler) ──
    let pad_x = 10i32;
    let max_rows = if show_threads { 7usize } else { 8usize };
    let max_scroll = total.saturating_sub(max_rows);
    let scroll = (profile.proc_scroll as usize).min(max_scroll);
    let visible_n = total.saturating_sub(scroll).min(max_rows);
    let right_x = (cur_card_w as i32 - pad_x - if max_scroll > 0 { 6 } else { 0 }).max(120);

    // Interactive Header (y = 10..32): [Mode Pill] [Sort Pill] [Range/CPU] [-]
    let hdr_base = 10 + asc + 2;
    // Left Mode Pill (x = 10..84, w = 74, h = 22)
    if *rlen < MAX_RECTS {
        rects[*rlen] = RectCmd {
            x: 10,
            y: 10,
            w: 74,
            h: 22,
            rgba: [p_col[0], p_col[1], p_col[2], 38],
        };
        *rlen += 1;
    }
    let mut mode_c = CellBuf::new();
    mode_c.ascii(
        if show_threads {
            b"Thr"
        } else if show_sys {
            b"All"
        } else {
            b"Apps"
        },
        COL_PRIMARY,
    );
    rb.push_centered_ids(47, hdr_base, STYLE_MICRO, mode_c.slice());

    // Middle Sort Pill (x = 90..186, w = 96, h = 22)
    if cur_card_w >= 196 {
        if *rlen < MAX_RECTS {
            rects[*rlen] = RectCmd {
                x: 90,
                y: 10,
                w: 96,
                h: 22,
                rgba: [255, 255, 255, 22],
            };
            *rlen += 1;
        }
        let mut sc = CellBuf::new();
        match sort_col {
            1 => {
                sc.ascii(if show_threads { b"C#" } else { b"RAM" }, COL_ON_SURFACE);
                sc.id(if sort_asc { SYM_UP } else { SYM_DOWN }, if sort_asc { COL_AMBER } else { COL_PRIMARY });
            }
            2 => {
                sc.ascii(if sort_asc { b"A-Z" } else { b"Z-A" }, COL_ON_SURFACE);
                sc.id(if sort_asc { SYM_UP } else { SYM_DOWN }, if sort_asc { COL_AMBER } else { COL_PRIMARY });
            }
            _ => {
                sc.ascii(b"CPU", COL_ON_SURFACE);
                sc.id(if sort_asc { SYM_UP } else { SYM_DOWN }, if sort_asc { COL_AMBER } else { COL_PRIMARY });
            }
        }
        rb.push_centered_ids(138, hdr_base, STYLE_MICRO, sc.slice());
    }

    // Right: compact range (`1-8/18`) or total CPU% + crisp `-` minimize button
    if cur_card_w >= 240 {
        let mut rc = CellBuf::new();
        if max_scroll > 0 {
            rc.u32((scroll + 1) as u32, COL_VARIANT);
            rc.ascii(b"-", COL_VARIANT);
            rc.u32((scroll + visible_n) as u32, COL_VARIANT);
            rc.ascii(b"/", COL_VARIANT);
            rc.u32(total as u32, COL_VARIANT);
        } else {
            rc.u32((s.cpu.total_permille as u32 + 5) / 10, COL_ON_SURFACE);
            rc.ascii(b"%", COL_VARIANT);
        }
        rc.ascii(b"  -", COL_ON_SURFACE);
        rb.push_right_aligned_ids(cur_card_w as i32 - pad_x, hdr_base, STYLE_MICRO, rc.slice());
    }

    // 1-px header hairline divider
    if *rlen < MAX_RECTS && cur_card_h >= 40 {
        rects[*rlen] = RectCmd {
            x: pad_x as i16,
            y: 36,
            w: (cur_card_w as i32 - pad_x * 2).max(16) as u16,
            h: 1,
            rgba: [255, 255, 255, 26],
        };
        *rlen += 1;
    }

    let row_h = 24i32;
    let clip_bottom = cur_card_h as i32 - 6;

    if show_threads {
        // ── Thread Profiler Mode: `CPU% | C# | TID | THREAD` (better than Scene fw_threads!) ──
        if 40 + 16 <= clip_bottom && cur_card_w >= 220 {
            let th_base = 40 + asc - 1;
            let mut x1 = 12i32;
            rb.push_ascii(&mut x1, th_base, STYLE_MICRO, b"CPU", COL_VARIANT);
            let mut x2 = 68i32;
            rb.push_ascii(&mut x2, th_base, STYLE_MICRO, b"C#", COL_VARIANT);
            let mut x3 = 102i32;
            rb.push_ascii(&mut x3, th_base, STYLE_MICRO, b"TID", COL_VARIANT);
            let mut x4 = 156i32;
            rb.push_ascii(&mut x4, th_base, STYLE_MICRO, b"THREAD", COL_VARIANT);
        }

        let list_top = 58i32;
        let mut y = list_top;
        let full_bar_w = (right_x - pad_x).max(40);

        if visible_n == 0 && y + row_h <= clip_bottom {
            let mut x = 14i32;
            rb.push_id(&mut x, y + asc, STYLE_MICRO, SYM_EMDASH, COL_VARIANT);
        } else {
            for &idx in &picked[scroll..scroll + visible_n] {
                if y + row_h > clip_bottom {
                    break;
                }
                let r = &s.procs.rows[idx];
                let base = y + asc + 2;
                let is_hot = r.cpu_permille >= 500;
                let is_warm = r.cpu_permille >= 250;
                let fc = if is_hot { e_col } else if is_warm { a_col } else { p_col };

                // Full-row Perfetto-style subtle load bar fill
                if *rlen < MAX_RECTS && r.cpu_permille > 0 {
                    let fill_w = (((r.cpu_permille.min(1000) as i32) * full_bar_w) / 1000).max(6);
                    rects[*rlen] = RectCmd {
                        x: pad_x as i16,
                        y: (y + 1) as i16,
                        w: fill_w as u16,
                        h: 20,
                        rgba: [fc[0], fc[1], fc[2], 36],
                    };
                    *rlen += 1;
                }

                // 1) CPU%
                let pcol = if is_hot { COL_ERROR } else if is_warm { COL_AMBER } else { COL_ON_SURFACE };
                let mut pc = CellBuf::new();
                pc.deci(r.cpu_permille as i32, pcol);
                pc.ascii(b"%", COL_VARIANT);
                rb.push_right_aligned_ids(60, base, STYLE_MICRO, pc.slice());

                // 2) Cluster-colored CPU core badge (`C0-1` little, `C2-6` big/mid, `C7` prime)
                let (badge_rgba, badge_col) = if r.last_cpu == 0xFF {
                    ([255, 255, 255, 16], COL_VARIANT)
                } else if r.last_cpu >= 7 {
                    ([e_col[0], e_col[1], e_col[2], 52], COL_ERROR)
                } else if r.last_cpu >= 2 {
                    ([t_col[0], t_col[1], t_col[2], 44], COL_TERTIARY)
                } else {
                    ([p_col[0], p_col[1], p_col[2], 40], COL_PRIMARY)
                };
                if *rlen < MAX_RECTS {
                    rects[*rlen] = RectCmd {
                        x: 65,
                        y: (y + 3) as i16,
                        w: 30,
                        h: 16,
                        rgba: badge_rgba,
                    };
                    *rlen += 1;
                }
                let mut cc = CellBuf::new();
                if r.last_cpu == 0xFF {
                    cc.ascii(b"--", badge_col);
                } else {
                    cc.ascii(b"C", badge_col);
                    cc.u32(r.last_cpu as u32, badge_col);
                }
                rb.push_centered_ids(80, base, STYLE_MICRO, cc.slice());

                // 3) TID
                let mut tx = 102i32;
                rb.push_u32(&mut tx, base, STYLE_MICRO, r.pid, COL_VARIANT);

                // 4) Thread comm
                let mut nx = 156i32;
                rb.push_ascii_clipped(&mut nx, right_x, base, STYLE_MICRO, s.procs.name_of(r), COL_ON_SURFACE);

                y += row_h;
            }
        }

        // Scrollbar for Threads mode
        if max_scroll > 0 && settled_expanded && *rlen + 2 <= MAX_RECTS {
            let track_h = (max_rows as i32) * row_h - 4;
            let thumb_h = ((track_h * (max_rows as i32)) / (total as i32)).clamp(16, track_h);
            let thumb_y = list_top + ((track_h - thumb_h) * (scroll as i32)) / (max_scroll as i32);
            let sb_x = (cur_card_w as i32 - 6) as i16;
            rects[*rlen] = RectCmd {
                x: sb_x,
                y: list_top as i16,
                w: 3,
                h: track_h as u16,
                rgba: [255, 255, 255, 24],
            };
            *rlen += 1;
            rects[*rlen] = RectCmd {
                x: sb_x,
                y: thumb_y as i16,
                w: 3,
                h: thumb_h as u16,
                rgba: [p_col[0], p_col[1], p_col[2], 195],
            };
            *rlen += 1;
        }
    } else {
        // ── Process Mode (`All` / `Apps`): 8 ultra-compact rows with Icon + Name + RAM + CPU% ──
        let list_top = 42i32;
        let mut y = list_top;
        let full_bar_w = (right_x - pad_x).max(40);

        if visible_n == 0 && y + row_h <= clip_bottom {
            let mut x = 14i32;
            rb.push_id(&mut x, y + asc, STYLE_MICRO, SYM_EMDASH, COL_VARIANT);
        } else {
            let text_x = 36i32;
            let ram_right_x = right_x - 56;

            for &idx in &picked[scroll..scroll + visible_n] {
                if y + row_h > clip_bottom {
                    break;
                }
                let r = &s.procs.rows[idx];
                let base = y + asc + 2;
                let raw_name = s.procs.name_of(r);
                let is_hot = r.cpu_permille >= 500;
                let is_warm = r.cpu_permille >= 250;
                let fc = if is_hot { e_col } else if is_warm { a_col } else { p_col };

                // 1) Full-row Perfetto-style subtle load bar fill
                if *rlen < MAX_RECTS && r.cpu_permille > 0 {
                    let fill_w = (((r.cpu_permille.min(1000) as i32) * full_bar_w) / 1000).max(6);
                    rects[*rlen] = RectCmd {
                        x: pad_x as i16,
                        y: (y + 1) as i16,
                        w: fill_w as u16,
                        h: 20,
                        rgba: [fc[0], fc[1], fc[2], 34],
                    };
                    *rlen += 1;
                }

                // 2) Crisp 18×18 scaled app icon OR dynamic 16×16 vector micro-icon
                let cached = icon_cache.get(r.uid);
                let mut drew_rgba = false;
                if let Some((_, Some(_))) = cached {
                    if *ilen < MAX_ICONS {
                        icons[*ilen] = IconCmd {
                            x: 12,
                            y: (y + 2) as i16,
                            uid: r.uid,
                        };
                        *ilen += 1;
                        drew_rgba = true;
                    }
                }
                if !drew_rgba && *milen < MAX_MINI_ICONS {
                    let is_kernel = raw_name == b"kernel"
                        || raw_name.starts_with(b"kworker")
                        || raw_name.starts_with(b"irq/")
                        || raw_name.starts_with(b"kswapd");
                    let is_media = raw_name.starts_with(b"media")
                        || raw_name.starts_with(b"audio")
                        || raw_name.starts_with(b"cam");
                    let kind = if is_kernel {
                        MiniIconKind::Cpu
                    } else if is_media {
                        MiniIconKind::Fps
                    } else {
                        MiniIconKind::Ram
                    };
                    let fg = if is_hot {
                        e_col
                    } else if is_warm {
                        a_col
                    } else if is_media {
                        t_col
                    } else {
                        p_col
                    };
                    let lvl = ((r.cpu_permille as u32 * 4).min(1000)) as u16;
                    mini_icons[*milen] = MiniIconCmd {
                        x: 13,
                        y: (y + 3) as i16,
                        kind,
                        level_permille: lvl,
                        flags: 0,
                        phase,
                        fg,
                        fg2: a_col,
                    };
                    *milen += 1;
                }

                // 3) Shortened 1-line name
                let has_ram = r.mem_kb >= 1024 && ram_right_x > text_x + 70;
                let name_max_x = if has_ram { ram_right_x - 46 } else { right_x - 56 };
                let mut short_buf = [0u8; 32];
                let display_name = match cached {
                    Some((lbl, _)) if !lbl.is_empty() => lbl,
                    _ => shorten_proc_name(raw_name, &mut short_buf),
                };
                let mut nx = text_x;
                rb.push_ascii_clipped(&mut nx, name_max_x, base, STYLE_MICRO, display_name, COL_ON_SURFACE);

                // 4) Right-aligned RAM (`412M` / `1.2G`) — zero extra syscalls!
                if has_ram {
                    let mut mc = CellBuf::new();
                    push_size_mb(&mut mc, r.mem_kb, COL_VARIANT);
                    rb.push_right_aligned_ids(ram_right_x, base, STYLE_MICRO, mc.slice());
                }

                // 5) Right-aligned tabular CPU % (`xx.x%`)
                let pct_col = if is_hot { COL_ERROR } else if is_warm { COL_AMBER } else { COL_ON_SURFACE };
                let mut c = CellBuf::new();
                c.deci(r.cpu_permille as i32, pct_col);
                c.ascii(b"%", COL_VARIANT);
                rb.push_right_aligned_ids(right_x, base, STYLE_MICRO, c.slice());

                y += row_h;
            }
        }

        // Scrollbar for Process mode
        if max_scroll > 0 && settled_expanded && *rlen + 2 <= MAX_RECTS {
            let track_h = (max_rows as i32) * row_h - 4;
            let thumb_h = ((track_h * (max_rows as i32)) / (total as i32)).clamp(16, track_h);
            let thumb_y = list_top + ((track_h - thumb_h) * (scroll as i32)) / (max_scroll as i32);
            let sb_x = (cur_card_w as i32 - 6) as i16;
            rects[*rlen] = RectCmd {
                x: sb_x,
                y: list_top as i16,
                w: 3,
                h: track_h as u16,
                rgba: [255, 255, 255, 24],
            };
            *rlen += 1;
            rects[*rlen] = RectCmd {
                x: sb_x,
                y: thumb_y as i16,
                w: 3,
                h: thumb_h as u16,
                rgba: [p_col[0], p_col[1], p_col[2], 195],
            };
            *rlen += 1;
        }
    }

    (buf_w, buf_h, cur_card_w, cur_card_h, rb.len, rb.bbox)
}

// ── Widget 3: Temperature ───────────────────────────────────────────────────

fn layout_temp(
    atlas: &AtlasView<'_>,
    profile: &HudProfile,
    s: &SnapshotCopy,
    cmds: &mut [GlyphCmd; MAX_CMDS],
) -> (u32, u32, usize, BBox) {
    let f = profile.fields[WidgetId::Temp as usize];
    let pad_x = 22i32;
    let gap = 18i32;
    let h = ((atlas.line_height(STYLE_VALUE) as i32) + 24).max(56) as u32;
    let base = (h as i32 - atlas.line_height(STYLE_VALUE) as i32) / 2 + atlas.ascent(STYLE_VALUE) as i32;

    let mut cells = 0u32;
    if f & field::CPU != 0 { cells += 1; }
    if f & field::GPU != 0 { cells += 1; }
    if f & field::BATTERY != 0 { cells += 1; }
    let w = (pad_x as u32 * 2 + cells.max(1) * 144).min(520);

    let mut rb = RunBuilder::new(atlas, cmds, w, h);
    let mut x = pad_x;

    let mut emit_temp = |lbl: &[u8], deci_c: i16, hot: i16| {
        let tcol = if deci_c >= hot { COL_ERROR } else { COL_ON_SURFACE };
        rb.push_ascii(&mut x, base, STYLE_LABEL, lbl, COL_VARIANT);
        rb.push_u32(&mut x, base, STYLE_VALUE, ((deci_c.max(0) as u32) + 5) / 10, tcol);
        rb.push_id(&mut x, base, STYLE_VALUE, SYM_DEGREE, tcol);
        x += gap;
    };

    if f & field::CPU != 0 {
        emit_temp(b"CPU ", s.thermal.cpu_deci_c, HOT_SOC_DECI_C);
    }
    if f & field::GPU != 0 {
        emit_temp(b"GPU ", s.thermal.gpu_deci_c, HOT_SOC_DECI_C);
    }
    if f & field::BATTERY != 0 {
        emit_temp(b"BAT ", s.thermal.bat_deci_c, HOT_BAT_DECI_C);
    }

    (w, h, rb.len, rb.bbox)
}

// ── Widget 4: Unified Network Monitor (1-Grafik Wi-Fi + Mobile Data + RTT) ──

fn layout_network(
    atlas: &AtlasView<'_>,
    s: &SnapshotCopy,
    cmds: &mut [GlyphCmd; MAX_CMDS],
    graph: &mut NetGraphState,
) -> (u32, u32, usize, BBox) {
    let pad_x = 22i32;
    let pad_y = 18i32;
    let w = 440u32;
    let graph_h = 104u16;
    let hdr_h = 34i32;
    let foot_h = 34i32;
    let h = (pad_y * 2 + hdr_h + 10 + graph_h as i32 + 12 + foot_h) as u32;

    let mut rb = RunBuilder::new(atlas, cmds, w, h);
    let right_x = w as i32 - pad_x;

    // 1) Header: transport label + signal dBm (left) | passive RTT ± jitter (right)
    let hdr_base = pad_y + atlas.ascent(STYLE_LABEL) as i32;
    let mut lx = pad_x;
    let lt = s.net.link_type;
    let has_wifi = (lt & LINK_WIFI) != 0;
    let has_cell = (lt & LINK_CELL) != 0;
    let has_vpn = (lt & LINK_VPN) != 0;

    if has_wifi && has_cell {
        rb.push_ascii(&mut lx, hdr_base, STYLE_LABEL, b"Wi-Fi+Cell", COL_PRIMARY);
    } else if has_wifi {
        let lbl: &[u8] = match s.net.wifi_standard {
            7 => b"Wi-Fi 7",
            6 => b"Wi-Fi 6",
            5 => b"Wi-Fi 5",
            _ => b"Wi-Fi",
        };
        rb.push_ascii(&mut lx, hdr_base, STYLE_LABEL, lbl, COL_PRIMARY);
        if s.net.wifi_rssi_dbm < 0 {
            rb.push_ascii(&mut lx, hdr_base, STYLE_MICRO, b" ", COL_VARIANT);
            rb.push_ascii(&mut lx, hdr_base, STYLE_MICRO, b"-", COL_VARIANT);
            rb.push_u32(&mut lx, hdr_base, STYLE_MICRO, s.net.wifi_rssi_dbm.unsigned_abs() as u32, COL_VARIANT);
            rb.push_ascii(&mut lx, hdr_base, STYLE_MICRO, b"dBm", COL_VARIANT);
        }
    } else if has_cell {
        let lbl: &[u8] = match s.net.cell_gen {
            6 => b"5G+",
            5 => b"5G NR",
            4 => b"4G LTE",
            3 => b"3G",
            _ => b"Mobile",
        };
        rb.push_ascii(&mut lx, hdr_base, STYLE_LABEL, lbl, COL_TERTIARY);
        if s.net.cell_rsrp_dbm < 0 {
            rb.push_ascii(&mut lx, hdr_base, STYLE_MICRO, b" -", COL_VARIANT);
            rb.push_u32(&mut lx, hdr_base, STYLE_MICRO, s.net.cell_rsrp_dbm.unsigned_abs() as u32, COL_VARIANT);
            rb.push_ascii(&mut lx, hdr_base, STYLE_MICRO, b"dBm", COL_VARIANT);
        }
    } else if (lt & LINK_ETH) != 0 {
        rb.push_ascii(&mut lx, hdr_base, STYLE_LABEL, b"Ethernet", COL_PRIMARY);
    } else {
        rb.push_ascii(&mut lx, hdr_base, STYLE_LABEL, b"Network", COL_VARIANT);
    }
    if has_vpn {
        rb.push_ascii(&mut lx, hdr_base, STYLE_MICRO, b" VPN", COL_AMBER);
    }

    // Right: passive RTT & jitter
    let mut rc = CellBuf::new();
    let rtt_ms = s.net.tcp_rtt_us / 1000;
    let jit_ms = s.net.tcp_rttvar_us / 1000;
    if rtt_ms > 0 {
        let rcol = if rtt_ms >= 120 { COL_ERROR } else { COL_PRIMARY };
        rc.u32(rtt_ms, rcol);
        rc.ascii(b"ms ", COL_VARIANT);
        rc.id(SYM_PLUSMINUS, COL_VARIANT);
        rc.u32(jit_ms, COL_VARIANT);
    } else {
        rc.id(SYM_EMDASH, COL_VARIANT);
        rc.ascii(b" ms", COL_VARIANT);
    }
    rb.push_right_aligned_ids(right_x, hdr_base, STYLE_MICRO, rc.slice());

    // 2) Populate 48-sample Unified Network Graph (oldest -> newest)
    let gy = pad_y + hdr_h + 10;
    let gw = (w as i32 - pad_x * 2) as u16;
    let len = (s.hist.net_len as usize).min(NET_GRAPH_SAMPLES).min(METRIC_HIST_LEN);
    let head = s.hist.net_head as usize;
    let mut peak = 64u32;

    graph.active = true;
    graph.x = pad_x as i16;
    graph.y = gy as i16;
    graph.w = gw;
    graph.h = graph_h;
    graph.count = len as u16;

    for i in 0..len {
        let ring_idx = (head + METRIC_HIST_LEN - len + i) % METRIC_HIST_LEN;
        let wr = s.hist.net_wifi_rx_kbps[ring_idx];
        let cr = s.hist.net_cell_rx_kbps[ring_idx];
        let tx = s.hist.net_tx_kbps[ring_idx];
        graph.wifi_rx[i] = wr;
        graph.cell_rx[i] = cr;
        graph.tx[i] = tx;
        peak = peak.max(wr.saturating_add(cr)).max(tx);
    }
    graph.max_kbps = peak;

    // Peak label inside top-left of graph
    let mut px = pad_x + 8;
    let py = gy + atlas.ascent(STYLE_MICRO) as i32 + 4;
    let mut pc = CellBuf::new();
    push_speed(&mut pc, peak.saturating_mul(1024), COL_VARIANT);
    for &(id, col) in pc.slice() {
        rb.push_id(&mut px, py, STYLE_MICRO, id, col);
    }

    // 3) Footer: live ↓/↑ speeds (left) | session W / M breakdown (right)
    let foot_base = gy + graph_h as i32 + 12 + atlas.ascent(STYLE_LABEL) as i32;
    let mut fx = pad_x;
    rb.push_id(&mut fx, foot_base, STYLE_LABEL, SYM_DOWN, COL_PRIMARY);
    let mut dl = CellBuf::new();
    push_speed(&mut dl, s.net.rx_bps, COL_ON_SURFACE);
    for &(id, col) in dl.slice() {
        rb.push_id(&mut fx, foot_base, STYLE_LABEL, id, col);
    }
    fx += 14;
    rb.push_id(&mut fx, foot_base, STYLE_LABEL, SYM_UP, COL_AMBER);
    let mut ul = CellBuf::new();
    push_speed(&mut ul, s.net.tx_bps, COL_ON_SURFACE);
    for &(id, col) in ul.slice() {
        rb.push_id(&mut fx, foot_base, STYLE_LABEL, id, col);
    }

    let mut sc = CellBuf::new();
    sc.ascii(b"W ", COL_PRIMARY);
    push_size_mb(&mut sc, s.net.wifi_session_kb, COL_VARIANT);
    sc.ascii(b" ", COL_VARIANT);
    sc.id(SYM_MIDDOT, COL_VARIANT);
    sc.ascii(b" M ", COL_TERTIARY);
    push_size_mb(&mut sc, s.net.cell_session_kb, COL_VARIANT);
    rb.push_right_aligned_ids(right_x, foot_base, STYLE_MICRO, sc.slice());

    (w, h, rb.len, rb.bbox)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dirty_check_skips_unchanged_and_renders_ping_pong_cleanly() {
        let mut comp = HudCompositor::new();
        let mut prof = HudProfile::default();
        prof.enabled_mask = (1 << WidgetId::Classic as u8)
            | (1 << WidgetId::Mini as u8)
            | (1 << WidgetId::Processes as u8)
            | (1 << WidgetId::Network as u8);

        let mut snap = SnapshotCopy::default();
        snap.fps.current_x100 = 12000;
        snap.cpu.total_permille = 420;
        snap.cpu.max_freq_khz = 2_800_000;
        snap.gpu.busy_permille = 680;
        snap.gpu.avg_mhz = 763;
        snap.thermal.cpu_deci_c = 450;
        snap.thermal.gpu_deci_c = 410;
        snap.mem.used_kb = 6_291_456;
        snap.mem.total_kb = 12_582_912;
        snap.net.link_type = LINK_WIFI | LINK_CELL | LINK_VPN;
        snap.net.wifi_rx_bps = 4_200_000;
        snap.net.cell_rx_bps = 1_100_000;
        snap.net.rx_bps = 5_300_000;
        snap.net.tx_bps = 620_000;
        snap.net.tcp_rtt_us = 18_000;
        snap.net.tcp_rttvar_us = 2_000;
        for i in 0..24 {
            snap.hist.push_net(2000 + i * 80, if i > 12 { 900 + i * 40 } else { 0 }, 400, 18);
        }
        snap.procs.push(10100, 1234, 642, 420_000, false, b"com.mobile.legends");
        comp.put_uid_meta(10100, b"Mobile Legends", &[0xcc; ICON_DIM * ICON_DIM * 4]);

        // Classic ping-pong dirty check
        let p0 = comp.plan_widget(WidgetId::Classic as usize, true, &prof, &snap);
        assert!(p0.enabled && p0.needs_redraw);
        let stride = p0.w as usize + 16;
        let mut buf0 = vec![0u8; stride * (p0.h as usize) * 4];
        let mut buf1 = vec![0u8; stride * (p0.h as usize) * 4];
        comp.render_widget(WidgetId::Classic as usize, &mut buf0, stride, 0);
        let p1 = comp.plan_widget(WidgetId::Classic as usize, true, &prof, &snap);
        assert!(!p1.needs_redraw);

        snap.fps.current_x100 = 9000;
        let p2 = comp.plan_widget(WidgetId::Classic as usize, true, &prof, &snap);
        assert!(p2.needs_redraw);
        comp.render_widget(WidgetId::Classic as usize, &mut buf1, stride, 1);
        assert_ne!(buf0, buf1);

        // Mini must be flush top-docked at y = 0!
        let pm = comp.plan_widget(WidgetId::Mini as usize, true, &prof, &snap);
        assert!(pm.enabled && pm.y == 0 && pm.h <= 44);
        let mut mbuf = vec![0u8; (pm.w as usize) * (pm.h as usize) * 4];
        comp.render_widget(WidgetId::Mini as usize, &mut mbuf, pm.w as usize, 0);

        // Processes with cached icon + micro-bar
        let pp = comp.plan_widget(WidgetId::Processes as usize, true, &prof, &snap);
        assert!(pp.enabled && pp.needs_redraw);
        let mut pbuf = vec![0u8; (pp.w as usize) * (pp.h as usize) * 4];
        comp.render_widget(WidgetId::Processes as usize, &mut pbuf, pp.w as usize, 0);

        // Unified Network 1-Grafik
        let pn = comp.plan_widget(WidgetId::Network as usize, true, &prof, &snap);
        assert!(pn.enabled && pn.needs_redraw);
        let mut nbuf = vec![0u8; (pn.w as usize) * (pn.h as usize) * 4];
        comp.render_widget(WidgetId::Network as usize, &mut nbuf, pn.w as usize, 0);
        assert!(nbuf.iter().any(|&b| b != 0));
    }
}
