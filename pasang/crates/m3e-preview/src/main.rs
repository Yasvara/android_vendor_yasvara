// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! `m3e-preview` — Zero-dependency Pure Rust No-Phone Dynamic UI Debugger & Visual Audit Suite
//! for Pulih Recovery and Yasvara OS.
//!
//! Modes:
//! 1. Headless Audit Mode:
//!      `m3e-preview --audit-dir <dir>`
//!    Renders 6 high-resolution PNG screenshots (540x1200 mobile portrait matching Poco F7 `onyx`
//!    9:20 aspect ratio + 1080x720 galleries/charts) and prints structured JSON + text audits.
//!
//! 2. Interactive Browser Live Debugger Mode:
//!      `m3e-preview --serve 127.0.0.1:8788`
//!    Serves a pure-Rust HTTP/1.1 interactive HTML5 `<canvas>` debugger with live 120 Hz spring
//!    physics, clickable `ButtonGroup` (15% expansion), draggable `Switch` & `Slider`, and live
//!    M3E <-> iOS + Dark <-> Light switching with zero phone required.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process;

mod browser_engine;
mod pulih_files;
mod ui_browser;
mod ui_files;
mod ui_recovery_screens;

// ============================================================================
// 1. Modular Core Bridge (`yasvara_m3e_core` Integration Seam)
// ============================================================================

/// Single cleanly isolated integration seam to `yasvara_m3e_core`.
/// Lead Integration can adjust any minor type or method signature right here
/// without touching the rasterizer, screen layouts, auditor, or HTTP server.
#[allow(dead_code)]
mod core_bridge {
    use yasvara_m3e_core::color::Color;
    use yasvara_m3e_core::components as m3e_components;
    use yasvara_m3e_core::generated;
    use yasvara_m3e_core::motion::{MotionScheme, SpringSpec};
    use yasvara_m3e_core::renderer as m3e_renderer;
    use yasvara_m3e_core::shapes::{self, RoundedPoly};
    use yasvara_m3e_core::theme::{DesignSystem, ThemeConfig, ThemeMode};

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum UiSystem {
        M3Expressive,
        IosStyle,
    }

    impl UiSystem {
        pub fn as_str(self) -> &'static str {
            match self {
                Self::M3Expressive => "M3Expressive",
                Self::IosStyle => "IosStyle",
            }
        }

        pub fn to_core(self) -> DesignSystem {
            match self {
                Self::M3Expressive => DesignSystem::M3Expressive,
                Self::IosStyle => DesignSystem::IosStyle,
            }
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum UiMode {
        Dark,
        Light,
    }

    impl UiMode {
        pub fn as_str(self) -> &'static str {
            match self {
                Self::Dark => "Dark",
                Self::Light => "Light",
            }
        }

        pub fn to_core(self) -> ThemeMode {
            match self {
                Self::Dark => ThemeMode::Dark,
                Self::Light => ThemeMode::Light,
            }
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum ShapeKind {
        Circle,
        SoftBurst,
        Cookie,
        Clover,
        Star,
        Pill,
    }

    impl ShapeKind {
        fn to_rounded_poly(self) -> RoundedPoly {
            match self {
                Self::Circle => RoundedPoly::circle(),
                Self::SoftBurst => RoundedPoly::soft_burst(),
                Self::Cookie => RoundedPoly::cookie(9),
                Self::Clover => RoundedPoly::clover_4_leaf(),
                Self::Star => RoundedPoly::star(5, 0.45, 0.15),
                Self::Pill => RoundedPoly::pill(),
            }
        }
    }

    #[derive(Clone, Copy, Debug)]
    pub struct Palette {
        pub label: &'static str,
        pub system: UiSystem,
        pub mode: UiMode,
        pub surface: u32,
        pub surface_container_low: u32,
        pub surface_container: u32,
        pub surface_container_high: u32,
        pub surface_container_highest: u32,
        pub on_surface: u32,
        pub on_surface_variant: u32,
        pub primary: u32,
        pub on_primary: u32,
        pub primary_container: u32,
        pub on_primary_container: u32,
        pub secondary: u32,
        pub on_secondary: u32,
        pub secondary_container: u32,
        pub on_secondary_container: u32,
        pub tertiary: u32,
        pub on_tertiary: u32,
        pub tertiary_container: u32,
        pub on_tertiary_container: u32,
        pub error: u32,
        pub on_error: u32,
        pub outline: u32,
        pub outline_variant: u32,
        pub scrim: u32,
        pub ios_green: u32,
        pub ios_orange: u32,
        pub ios_purple: u32,
        pub ios_teal: u32,
    }

    #[derive(Clone, Debug)]
    pub struct ManifestSummary {
        pub upstream_version: &'static str,
        pub token_count: usize,
        pub shape_count: usize,
        pub icon_count: usize,
        pub component_catalog_count: usize,
    }

    #[derive(Clone, Copy, Debug)]
    pub struct SpringParams {
        pub name: &'static str,
        pub scheme: &'static str,
        pub kind: &'static str,
        pub stiffness: f32,
        pub damping_ratio: f32,
    }

    #[inline]
    fn argb_u32(c: Color) -> u32 {
        c.to_argb()
    }

    /// Resolve a full theme palette from `yasvara_m3e_core::theme::ThemeConfig`.
    pub fn resolve_palette(system: UiSystem, mode: UiMode) -> Palette {
        let cfg = match (system, mode) {
            (UiSystem::M3Expressive, UiMode::Dark) => ThemeConfig::m3e_dark(),
            (UiSystem::M3Expressive, UiMode::Light) => ThemeConfig::m3e_light(),
            (UiSystem::IosStyle, UiMode::Dark) => ThemeConfig::ios_dark(),
            (UiSystem::IosStyle, UiMode::Light) => ThemeConfig::ios_light(),
        };
        let cs = &cfg.colors;
        let label = match (system, mode) {
            (UiSystem::M3Expressive, UiMode::Dark) => "M3E Dark",
            (UiSystem::M3Expressive, UiMode::Light) => "M3E Light",
            (UiSystem::IosStyle, UiMode::Dark) => "iOS Dark",
            (UiSystem::IosStyle, UiMode::Light) => "iOS Light",
        };
        let (ios_green, ios_orange, ios_purple, ios_teal) = match mode {
            UiMode::Dark => (0xFF30D158, 0xFFFF9F0A, 0xFFBF5AF2, 0xFF64D2FF),
            UiMode::Light => (0xFF34C759, 0xFFFF9500, 0xFFAF52DE, 0xFF32ADE6),
        };
        Palette {
            label,
            system,
            mode,
            surface: argb_u32(cs.surface),
            surface_container_low: argb_u32(cs.surface_container_low),
            surface_container: argb_u32(cs.surface_container),
            surface_container_high: argb_u32(cs.surface_container_high),
            surface_container_highest: argb_u32(cs.surface_container_highest),
            on_surface: argb_u32(cs.on_surface),
            on_surface_variant: argb_u32(cs.on_surface_variant),
            primary: argb_u32(cs.primary),
            on_primary: argb_u32(cs.on_primary),
            primary_container: argb_u32(cs.primary_container),
            on_primary_container: argb_u32(cs.on_primary_container),
            secondary: argb_u32(cs.secondary),
            on_secondary: argb_u32(cs.on_secondary),
            secondary_container: argb_u32(cs.secondary_container),
            on_secondary_container: argb_u32(cs.on_secondary_container),
            tertiary: argb_u32(cs.tertiary),
            on_tertiary: argb_u32(cs.on_tertiary),
            tertiary_container: argb_u32(cs.tertiary_container),
            on_tertiary_container: argb_u32(cs.on_tertiary_container),
            error: argb_u32(cs.error),
            on_error: argb_u32(cs.on_error),
            outline: argb_u32(cs.outline),
            outline_variant: argb_u32(cs.outline_variant),
            scrim: argb_u32(cs.scrim),
            ios_green,
            ios_orange,
            ios_purple,
            ios_teal,
        }
    }

    /// Compute WCAG 2.1 contrast ratio via `yasvara_m3e_core::color::Color::contrast_ratio`.
    pub fn wcag_contrast(fg_argb: u32, bg_argb: u32) -> f32 {
        Color::from_argb(fg_argb).contrast_ratio(Color::from_argb(bg_argb))
    }

    /// Query upstream manifest metadata from `yasvara_m3e_core::generated`.
    pub fn manifest_summary() -> ManifestSummary {
        // Touch renderer & components module symbols so integration verifies module linkage.
        let _ = core::mem::size_of::<m3e_renderer::Framebuffer>();
        let _ = core::mem::size_of::<m3e_components::RectF>();
        ManifestSummary {
            upstream_version: generated::tokens::manifest::UPSTREAM_TOKEN_VERSION,
            token_count: generated::tokens::manifest::GENERATED_CONST_COUNT,
            shape_count: generated::shapes::ALL_M3E_SHAPES.len(),
            icon_count: generated::icons::ALL_ICONS.len(),
            component_catalog_count: 10,
        }
    }

    /// Read all 6 spring curves (Expressive, Standard, iOS x Spatial & Effects)
    /// directly from `yasvara_m3e_core::motion::MotionScheme`.
    pub fn spring_catalog() -> [SpringParams; 6] {
        let exp = MotionScheme::expressive();
        let std_m = MotionScheme::standard();
        let ios = MotionScheme::ios();
        fn from_spec(
            name: &'static str,
            scheme: &'static str,
            kind: &'static str,
            s: SpringSpec,
        ) -> SpringParams {
            SpringParams {
                name,
                scheme,
                kind,
                stiffness: s.stiffness,
                damping_ratio: s.damping_ratio,
            }
        }
        [
            from_spec("Expressive Spatial", "expressive", "spatial", exp.default_spatial),
            from_spec("Expressive Effects", "expressive", "effects", exp.default_effects),
            from_spec("Standard Spatial", "standard", "spatial", std_m.default_spatial),
            from_spec("Standard Effects", "standard", "effects", std_m.default_effects),
            from_spec("iOS Spatial", "ios", "spatial", ios.default_spatial),
            from_spec("iOS Effects", "ios", "effects", ios.default_effects),
        ]
    }

    /// Sample a normalized contour (centered at (0,0), radius ~1.0) for an M3E shape
    /// using `yasvara_m3e_core::shapes::RoundedPoly` + `flatten_cubics`.
    pub fn sample_shape_points(shape: ShapeKind, _segments: usize) -> Vec<(f32, f32)> {
        let poly = shape.to_rounded_poly();
        shapes::flatten_cubics(&poly, 0.0, 0.0, 1.0, 10)
            .into_iter()
            .map(|pt| (pt.x, pt.y))
            .collect()
    }

    /// Sample a morph contour between two M3E shapes at `t in [0.0, 1.0]`
    /// using `yasvara_m3e_core::shapes::morph_polygons`.
    pub fn sample_morph_points(
        from: ShapeKind,
        to: ShapeKind,
        t: f32,
        _segments: usize,
    ) -> Vec<(f32, f32)> {
        let a = from.to_rounded_poly();
        let b = to.to_rounded_poly();
        let morphed = shapes::morph_polygons(&a, &b, t);
        shapes::flatten_cubics(&morphed, 0.0, 0.0, 1.0, 10)
            .into_iter()
            .map(|pt| (pt.x, pt.y))
            .collect()
    }

    pub fn gallery_shapes() -> [(&'static str, ShapeKind); 6] {
        [
            ("Circle", ShapeKind::Circle),
            ("SoftBurst", ShapeKind::SoftBurst),
            ("Cookie", ShapeKind::Cookie),
            ("Clover", ShapeKind::Clover),
            ("Star", ShapeKind::Star),
            ("Pill", ShapeKind::Pill),
        ]
    }

    pub fn morph_endpoints() -> (ShapeKind, ShapeKind) {
        (ShapeKind::SoftBurst, ShapeKind::Clover)
    }
}

use core_bridge::{ManifestSummary, Palette, SpringParams, UiMode, UiSystem};

// ============================================================================
// 2. Pure-Rust RGBA8 -> PNG Encoder (Zero External Crates)
// ============================================================================

mod png {
    fn crc32(data: &[u8]) -> u32 {
        #[cfg(all(target_arch = "aarch64", target_feature = "crc"))]
        {
            // SAFETY: `crc` target feature is statically enabled at compile time.
            unsafe { !crc32_ieee_aarch64(0xFFFF_FFFFu32, data) }
        }
        #[cfg(all(target_arch = "aarch64", not(target_feature = "crc")))]
        {
            if std::arch::is_aarch64_feature_detected!("crc") {
                return unsafe { !crc32_ieee_aarch64(0xFFFF_FFFFu32, data) };
            }
            !crc32_ieee_scalar(0xFFFF_FFFFu32, data)
        }
        #[cfg(not(target_arch = "aarch64"))]
        {
            !crc32_ieee_scalar(0xFFFF_FFFFu32, data)
        }
    }

    #[cfg(target_arch = "aarch64")]
    #[target_feature(enable = "crc")]
    unsafe fn crc32_ieee_aarch64(mut crc: u32, data: &[u8]) -> u32 {
        use core::arch::aarch64::{__crc32b, __crc32d, __crc32h, __crc32w};
        let mut i = 0usize;
        let n = data.len();
        while i + 8 <= n {
            let word = u64::from_le_bytes([
                data[i],
                data[i + 1],
                data[i + 2],
                data[i + 3],
                data[i + 4],
                data[i + 5],
                data[i + 6],
                data[i + 7],
            ]);
            crc = __crc32d(crc, word);
            i += 8;
        }
        if i + 4 <= n {
            let word = u32::from_le_bytes([data[i], data[i + 1], data[i + 2], data[i + 3]]);
            crc = __crc32w(crc, word);
            i += 4;
        }
        if i + 2 <= n {
            let half = u16::from_le_bytes([data[i], data[i + 1]]);
            crc = __crc32h(crc, half);
            i += 2;
        }
        if i < n {
            crc = __crc32b(crc, data[i]);
        }
        crc
    }

    #[cfg(any(not(all(target_arch = "aarch64", target_feature = "crc")), test))]
    fn crc32_ieee_scalar(mut crc: u32, data: &[u8]) -> u32 {
        const TABLE: [u32; 256] = {
            let mut t = [0u32; 256];
            let mut i = 0usize;
            while i < 256 {
                let mut c = i as u32;
                let mut k = 0;
                while k < 8 {
                    c = if c & 1 != 0 {
                        0xEDB8_8320u32 ^ (c >> 1)
                    } else {
                        c >> 1
                    };
                    k += 1;
                }
                t[i] = c;
                i += 1;
            }
            t
        };
        for &b in data {
            crc = TABLE[((crc as u8) ^ b) as usize] ^ (crc >> 8);
        }
        crc
    }

    fn adler32(data: &[u8]) -> u32 {
        const MOD: u32 = 65521;
        const NMAX: usize = 5552;
        let mut a: u32 = 1;
        let mut b: u32 = 0;
        for chunk in data.chunks(NMAX) {
            for &byte in chunk {
                a += byte as u32;
                b += a;
            }
            a %= MOD;
            b %= MOD;
        }
        (b << 16) | a
    }

    fn push_chunk(out: &mut Vec<u8>, tag: &[u8; 4], payload: &[u8]) {
        out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        let crc_start = out.len();
        out.extend_from_slice(tag);
        out.extend_from_slice(payload);
        let crc = crc32(&out[crc_start..]);
        out.extend_from_slice(&crc.to_be_bytes());
    }

    /// Encodes tightly packed RGBA8 pixels (`width * height * 4` bytes) into a
    /// standards-compliant PNG byte vector using uncompressed DEFLATE stored blocks.
    pub fn encode_rgba(width: u32, height: u32, rgba: &[u8]) -> Vec<u8> {
        let row_bytes = (width as usize) * 4;
        assert_eq!(rgba.len(), row_bytes * (height as usize));

        // Build filtered scanlines (filter type 0 = None).
        let raw_len = (row_bytes + 1) * (height as usize);
        let mut raw = Vec::with_capacity(raw_len);
        for y in 0..(height as usize) {
            raw.push(0u8);
            let start = y * row_bytes;
            raw.extend_from_slice(&rgba[start..start + row_bytes]);
        }

        // Wrap in a valid zlib stream (CMF=0x78, FLG=0x01) with stored DEFLATE blocks (<= 65535 bytes each).
        let max_block = 65535usize;
        let num_blocks = raw.len().div_ceil(max_block);
        let mut zlib = Vec::with_capacity(2 + raw.len() + num_blocks * 5 + 4);
        zlib.push(0x78);
        zlib.push(0x01);

        let mut offset = 0usize;
        while offset < raw.len() {
            let chunk_len = (raw.len() - offset).min(max_block);
            let is_final = offset + chunk_len >= raw.len();
            zlib.push(if is_final { 0x01 } else { 0x00 });
            let len16 = chunk_len as u16;
            zlib.extend_from_slice(&len16.to_le_bytes());
            zlib.extend_from_slice(&(!len16).to_le_bytes());
            zlib.extend_from_slice(&raw[offset..offset + chunk_len]);
            offset += chunk_len;
        }
        zlib.extend_from_slice(&adler32(&raw).to_be_bytes());

        let mut png = Vec::with_capacity(zlib.len() + 64);
        png.extend_from_slice(&[137, 80, 78, 71, 13, 10, 26, 10]);

        let mut ihdr = [0u8; 13];
        ihdr[0..4].copy_from_slice(&width.to_be_bytes());
        ihdr[4..8].copy_from_slice(&height.to_be_bytes());
        ihdr[8] = 8; // bit depth
        ihdr[9] = 6; // RGBA
        ihdr[10] = 0; // compression
        ihdr[11] = 0; // filter
        ihdr[12] = 0; // interlace
        push_chunk(&mut png, b"IHDR", &ihdr);
        push_chunk(&mut png, b"IDAT", &zlib);
        push_chunk(&mut png, b"IEND", &[]);
        png
    }
}

// ============================================================================
// 3. Zero-Overlap HitBox Tracker
// ============================================================================

#[derive(Clone, Debug)]
struct HitBox {
    id: String,
    layer: u8,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
}

impl HitBox {
    fn intersects(&self, other: &Self) -> bool {
        if self.layer != other.layer {
            return false;
        }
        const EPS: f32 = 0.25;
        self.x + EPS < other.x + other.w
            && other.x + EPS < self.x + self.w
            && self.y + EPS < other.y + other.h
            && other.y + EPS < self.y + self.h
    }
}

#[derive(Default, Clone, Debug)]
struct HitBoxRegistry {
    boxes: Vec<HitBox>,
}

impl HitBoxRegistry {
    fn register(&mut self, id: impl Into<String>, layer: u8, x: f32, y: f32, w: f32, h: f32) {
        self.boxes.push(HitBox {
            id: id.into(),
            layer,
            x,
            y,
            w,
            h,
        });
    }

    fn hit_test(&self, px: f32, py: f32) -> Option<&HitBox> {
        let max_layer = self.boxes.iter().map(|b| b.layer).max().unwrap_or(0);
        for layer in (0..=max_layer).rev() {
            for b in self.boxes.iter().rev() {
                if b.layer == layer
                    && px >= b.x
                    && px <= b.x + b.w
                    && py >= b.y
                    && py <= b.y + b.h
                {
                    return Some(b);
                }
            }
        }
        None
    }

    fn find_overlaps(&self) -> Vec<(String, String)> {
        let mut overlaps = Vec::new();
        for i in 0..self.boxes.len() {
            for j in (i + 1)..self.boxes.len() {
                if self.boxes[i].intersects(&self.boxes[j]) {
                    overlaps.push((self.boxes[i].id.clone(), self.boxes[j].id.clone()));
                }
            }
        }
        overlaps
    }
}

// ============================================================================
// 4. Anti-Aliased Software Rasterizer & Vector Primitives
// ============================================================================

#[derive(Clone, Copy)]
enum Align {
    Left,
    Center,
    Right,
}

struct Canvas {
    w: u32,
    h: u32,
    rgba: Vec<u8>,
}

impl Canvas {
    fn new(w: u32, h: u32, bg_argb: u32) -> Self {
        let mut rgba = vec![0u8; (w as usize) * (h as usize) * 4];
        let (a, r, g, b) = unpack_argb(bg_argb);
        for px in rgba.chunks_exact_mut(4) {
            px[0] = r;
            px[1] = g;
            px[2] = b;
            px[3] = a;
        }
        Self { w, h, rgba }
    }

    #[inline]
    fn blend_px(&mut self, x: i32, y: i32, argb: u32, cov: f32) {
        if x < 0 || y < 0 || x >= self.w as i32 || y >= self.h as i32 || cov <= 0.001 {
            return;
        }
        let (a, sr, sg, sb) = unpack_argb(argb);
        let alpha = (a as f32 / 255.0) * cov.clamp(0.0, 1.0);
        if alpha <= 0.001 {
            return;
        }
        let idx = ((y as usize) * (self.w as usize) + (x as usize)) * 4;
        let inv = 1.0 - alpha;
        self.rgba[idx] = (sr as f32 * alpha + self.rgba[idx] as f32 * inv).round() as u8;
        self.rgba[idx + 1] =
            (sg as f32 * alpha + self.rgba[idx + 1] as f32 * inv).round() as u8;
        self.rgba[idx + 2] =
            (sb as f32 * alpha + self.rgba[idx + 2] as f32 * inv).round() as u8;
        self.rgba[idx + 3] = 255;
    }

    fn fill_rect(&mut self, x: f32, y: f32, w: f32, h: f32, argb: u32) {
        let x0 = x.floor().max(0.0) as i32;
        let y0 = y.floor().max(0.0) as i32;
        let x1 = (x + w).ceil().min(self.w as f32) as i32;
        let y1 = (y + h).ceil().min(self.h as f32) as i32;
        for py in y0..y1 {
            for px in x0..x1 {
                self.blend_px(px, py, argb, 1.0);
            }
        }
    }

    /// SDF rounded rectangle with independent corner radii `[tl, tr, br, bl]`.
    fn fill_rrect_corners(&mut self, x: f32, y: f32, w: f32, h: f32, radii: [f32; 4], argb: u32) {
        let x0 = (x - 1.5).floor().max(0.0) as i32;
        let y0 = (y - 1.5).floor().max(0.0) as i32;
        let x1 = (x + w + 1.5).ceil().min(self.w as f32) as i32;
        let y1 = (y + h + 1.5).ceil().min(self.h as f32) as i32;
        let cx = x + w * 0.5;
        let cy = y + h * 0.5;
        let hw = w * 0.5;
        let hh = h * 0.5;

        for py in y0..y1 {
            let dy = (py as f32 + 0.5) - cy;
            for px in x0..x1 {
                let dx = (px as f32 + 0.5) - cx;
                let r = match (dx >= 0.0, dy >= 0.0) {
                    (false, false) => radii[0], // top-left
                    (true, false) => radii[1],  // top-right
                    (true, true) => radii[2],   // bottom-right
                    (false, true) => radii[3],  // bottom-left
                }
                .min(hw.min(hh));
                let qx = dx.abs() - (hw - r);
                let qy = dy.abs() - (hh - r);
                let dist = qx.max(0.0).hypot(qy.max(0.0)) + qx.max(qy).min(0.0) - r;
                let cov = (0.5 - dist).clamp(0.0, 1.0);
                if cov > 0.0 {
                    self.blend_px(px, py, argb, cov);
                }
            }
        }
    }

    fn fill_rrect(&mut self, x: f32, y: f32, w: f32, h: f32, r: f32, argb: u32) {
        self.fill_rrect_corners(x, y, w, h, [r, r, r, r], argb);
    }

    fn stroke_rrect(&mut self, x: f32, y: f32, w: f32, h: f32, r: f32, stroke_w: f32, argb: u32) {
        let x0 = (x - stroke_w - 1.5).floor().max(0.0) as i32;
        let y0 = (y - stroke_w - 1.5).floor().max(0.0) as i32;
        let x1 = (x + w + stroke_w + 1.5).ceil().min(self.w as f32) as i32;
        let y1 = (y + h + stroke_w + 1.5).ceil().min(self.h as f32) as i32;
        let cx = x + w * 0.5;
        let cy = y + h * 0.5;
        let hw = w * 0.5;
        let hh = h * 0.5;
        let rr = r.min(hw.min(hh));
        let half_s = stroke_w * 0.5;

        for py in y0..y1 {
            let dy = (py as f32 + 0.5) - cy;
            for px in x0..x1 {
                let dx = (px as f32 + 0.5) - cx;
                let qx = dx.abs() - (hw - rr);
                let qy = dy.abs() - (hh - rr);
                let dist = qx.max(0.0).hypot(qy.max(0.0)) + qx.max(qy).min(0.0) - rr;
                let cov = (half_s + 0.5 - dist.abs()).clamp(0.0, 1.0);
                if cov > 0.0 {
                    self.blend_px(px, py, argb, cov);
                }
            }
        }
    }

    /// Continuous squircle (superellipse corner smoothing) for authentic iOS cards/icons.
    fn fill_squircle(&mut self, x: f32, y: f32, w: f32, h: f32, r: f32, argb: u32) {
        // Superellipse n=4.5 corner approximation blended over rounded box bounds.
        let x0 = (x - 1.5).floor().max(0.0) as i32;
        let y0 = (y - 1.5).floor().max(0.0) as i32;
        let x1 = (x + w + 1.5).ceil().min(self.w as f32) as i32;
        let y1 = (y + h + 1.5).ceil().min(self.h as f32) as i32;
        let cx = x + w * 0.5;
        let cy = y + h * 0.5;
        let hw = w * 0.5;
        let hh = h * 0.5;
        let rr = (r * 1.18).min(hw.min(hh));
        let n = 4.2f32;

        for py in y0..y1 {
            let dy = ((py as f32 + 0.5) - cy).abs();
            for px in x0..x1 {
                let dx = ((px as f32 + 0.5) - cx).abs();
                let qx = (dx - (hw - rr)).max(0.0);
                let qy = (dy - (hh - rr)).max(0.0);
                let dist = if qx > 0.0 && qy > 0.0 {
                    (qx.powf(n) + qy.powf(n)).powf(1.0 / n) - rr
                } else {
                    (dx - hw).max(dy - hh)
                };
                let cov = (0.5 - dist).clamp(0.0, 1.0);
                if cov > 0.0 {
                    self.blend_px(px, py, argb, cov);
                }
            }
        }
    }

    fn fill_circle(&mut self, cx: f32, cy: f32, r: f32, argb: u32) {
        let x0 = (cx - r - 1.5).floor().max(0.0) as i32;
        let y0 = (cy - r - 1.5).floor().max(0.0) as i32;
        let x1 = (cx + r + 1.5).ceil().min(self.w as f32) as i32;
        let y1 = (cy + r + 1.5).ceil().min(self.h as f32) as i32;
        for py in y0..y1 {
            let dy = (py as f32 + 0.5) - cy;
            for px in x0..x1 {
                let dx = (px as f32 + 0.5) - cx;
                let dist = dx.hypot(dy) - r;
                let cov = (0.5 - dist).clamp(0.0, 1.0);
                if cov > 0.0 {
                    self.blend_px(px, py, argb, cov);
                }
            }
        }
    }

    fn stroke_circle(&mut self, cx: f32, cy: f32, r: f32, stroke_w: f32, argb: u32) {
        let half = stroke_w * 0.5;
        let x0 = (cx - r - half - 1.5).floor().max(0.0) as i32;
        let y0 = (cy - r - half - 1.5).floor().max(0.0) as i32;
        let x1 = (cx + r + half + 1.5).ceil().min(self.w as f32) as i32;
        let y1 = (cy + r + half + 1.5).ceil().min(self.h as f32) as i32;
        for py in y0..y1 {
            let dy = (py as f32 + 0.5) - cy;
            for px in x0..x1 {
                let dx = (px as f32 + 0.5) - cx;
                let dist = (dx.hypot(dy) - r).abs();
                let cov = (half + 0.5 - dist).clamp(0.0, 1.0);
                if cov > 0.0 {
                    self.blend_px(px, py, argb, cov);
                }
            }
        }
    }

    fn draw_line(&mut self, x0: f32, y0: f32, x1: f32, y1: f32, width: f32, argb: u32) {
        let half = width * 0.5;
        let min_x = (x0.min(x1) - half - 1.5).floor().max(0.0) as i32;
        let min_y = (y0.min(y1) - half - 1.5).floor().max(0.0) as i32;
        let max_x = (x0.max(x1) + half + 1.5).ceil().min(self.w as f32) as i32;
        let max_y = (y0.max(y1) + half + 1.5).ceil().min(self.h as f32) as i32;
        let vx = x1 - x0;
        let vy = y1 - y0;
        let len2 = (vx * vx + vy * vy).max(1e-6);

        for py in min_y..max_y {
            let fy = py as f32 + 0.5;
            for px in min_x..max_x {
                let fx = px as f32 + 0.5;
                let t = (((fx - x0) * vx + (fy - y0) * vy) / len2).clamp(0.0, 1.0);
                let dx = fx - (x0 + t * vx);
                let dy = fy - (y0 + t * vy);
                let dist = dx.hypot(dy);
                let cov = (half + 0.5 - dist).clamp(0.0, 1.0);
                if cov > 0.0 {
                    self.blend_px(px, py, argb, cov);
                }
            }
        }
    }

    fn draw_dashed_hline(&mut self, x0: f32, x1: f32, y: f32, dash: f32, gap: f32, width: f32, argb: u32) {
        let mut x = x0;
        while x < x1 {
            let end = (x + dash).min(x1);
            self.draw_line(x, y, end, y, width, argb);
            x += dash + gap;
        }
    }

    fn draw_polyline(&mut self, pts: &[(f32, f32)], width: f32, argb: u32) {
        for pair in pts.windows(2) {
            self.draw_line(pair[0].0, pair[0].1, pair[1].0, pair[1].1, width, argb);
        }
    }

    /// 2x2 super-sampled polygon fill for crisp M3E expressive shapes.
    fn fill_polygon(&mut self, pts: &[(f32, f32)], argb: u32) {
        if pts.len() < 3 {
            return;
        }
        let mut min_x = f32::MAX;
        let mut min_y = f32::MAX;
        let mut max_x = f32::MIN;
        let mut max_y = f32::MIN;
        for &(x, y) in pts {
            min_x = min_x.min(x);
            min_y = min_y.min(y);
            max_x = max_x.max(x);
            max_y = max_y.max(y);
        }
        let x0 = min_x.floor().max(0.0) as i32;
        let y0 = min_y.floor().max(0.0) as i32;
        let x1 = max_x.ceil().min(self.w as f32) as i32;
        let y1 = max_y.ceil().min(self.h as f32) as i32;

        const SUB: [(f32, f32); 4] = [(0.25, 0.25), (0.75, 0.25), (0.25, 0.75), (0.75, 0.75)];
        for py in y0..y1 {
            for px in x0..x1 {
                let mut hits = 0u8;
                for &(ox, oy) in &SUB {
                    if point_in_polygon(px as f32 + ox, py as f32 + oy, pts) {
                        hits += 1;
                    }
                }
                if hits > 0 {
                    self.blend_px(px, py, argb, hits as f32 * 0.25);
                }
            }
        }
    }

    /// M3 Expressive Wavy Progress Bar (sinusoidal active segment + flat track).
    fn draw_wavy_progress(
        &mut self,
        x: f32,
        y: f32,
        w: f32,
        progress: f32,
        active_color: u32,
        track_color: u32,
    ) {
        self.draw_wavy_progress_phase(x, y, w, progress, 0.0, active_color, track_color);
    }

    fn draw_wavy_progress_phase(
        &mut self,
        x: f32,
        y: f32,
        w: f32,
        progress: f32,
        phase: f32,
        active_color: u32,
        track_color: u32,
    ) {
        let p = progress.clamp(0.0, 1.0);
        let split_x = x + w * p;
        let gap = 8.0;

        // Remaining flat track
        if split_x + gap < x + w {
            self.draw_line(split_x + gap, y, x + w, y, 6.0, track_color);
            self.fill_circle(x + w - 1.0, y, 3.0, active_color);
        }

        // Sinusoidal wavy active curve
        let steps = ((w * p) / 2.0).max(8.0) as usize;
        let mut pts = Vec::with_capacity(steps + 1);
        for i in 0..=steps {
            let t = i as f32 / steps as f32;
            let px = x + t * (w * p);
            let py = y + ((px - x) * 0.22 + phase).sin() * 4.5;
            pts.push((px, py));
        }
        self.draw_polyline(&pts, 5.5, active_color);
    }

    /// Crisp 5x7 pixel-clean vector/bitmap font renderer (full printable ASCII).
    fn draw_text(&mut self, x: f32, y: f32, text: &str, scale: f32, argb: u32, align: Align) {
        let char_w = 6.0 * scale;
        let total_w = (text.chars().count() as f32) * char_w;
        let start_x = match align {
            Align::Left => x,
            Align::Center => x - total_w * 0.5,
            Align::Right => x - total_w,
        };
        let mut cursor_x = start_x;
        let px_size = scale.max(1.0);
        for ch in text.chars() {
            let glyph = glyph_5x7(ch);
            for (row, &bits) in glyph.iter().enumerate() {
                for col in 0..5 {
                    if (bits >> (4 - col)) & 1 == 1 {
                        let gx = cursor_x + col as f32 * scale;
                        let gy = y + row as f32 * scale;
                        self.fill_rect(gx, gy, px_size, px_size, argb);
                    }
                }
            }
            cursor_x += char_w;
        }
    }

    /// Crisp 48px-ready Material Symbols vector icon renderer.
    fn draw_icon(&mut self, name: &str, cx: f32, cy: f32, size: f32, color: u32) {
        let r = size * 0.42;
        let sw = (size * 0.095).max(2.0);
        match name {
            "install" => {
                // Downward arrow into tray
                self.draw_line(cx, cy - r * 0.85, cx, cy + r * 0.35, sw, color);
                self.draw_line(cx - r * 0.45, cy - r * 0.05, cx, cy + r * 0.40, sw, color);
                self.draw_line(cx + r * 0.45, cy - r * 0.05, cx, cy + r * 0.40, sw, color);
                self.draw_line(cx - r * 0.75, cy + r * 0.75, cx + r * 0.75, cy + r * 0.75, sw, color);
                self.draw_line(cx - r * 0.75, cy + r * 0.45, cx - r * 0.75, cy + r * 0.75, sw, color);
                self.draw_line(cx + r * 0.75, cy + r * 0.45, cx + r * 0.75, cy + r * 0.75, sw, color);
            }
            "wipe" => {
                // Trash bin
                self.draw_line(cx - r * 0.75, cy - r * 0.55, cx + r * 0.75, cy - r * 0.55, sw, color);
                self.draw_line(cx - r * 0.25, cy - r * 0.82, cx + r * 0.25, cy - r * 0.82, sw, color);
                self.stroke_rrect(cx - r * 0.55, cy - r * 0.52, r * 1.1, r * 1.32, r * 0.16, sw, color);
                self.draw_line(cx - r * 0.18, cy - r * 0.2, cx - r * 0.18, cy + r * 0.45, sw * 0.8, color);
                self.draw_line(cx + r * 0.18, cy - r * 0.2, cx + r * 0.18, cy + r * 0.45, sw * 0.8, color);
            }
            "backup" => {
                // Cloud / archive box with upward arrow
                self.stroke_rrect(cx - r * 0.82, cy - r * 0.65, r * 1.64, r * 1.35, r * 0.28, sw, color);
                self.draw_line(cx, cy + r * 0.35, cx, cy - r * 0.32, sw, color);
                self.draw_line(cx - r * 0.35, cy, cx, cy - r * 0.35, sw, color);
                self.draw_line(cx + r * 0.35, cy, cx, cy - r * 0.35, sw, color);
            }
            "terminal" => {
                // Rounded console with >_
                self.stroke_rrect(cx - r * 0.88, cy - r * 0.70, r * 1.76, r * 1.40, r * 0.24, sw, color);
                self.draw_line(cx - r * 0.48, cy - r * 0.25, cx - r * 0.12, cy + r * 0.02, sw, color);
                self.draw_line(cx - r * 0.48, cy + r * 0.29, cx - r * 0.12, cy + r * 0.02, sw, color);
                self.draw_line(cx + r * 0.06, cy + r * 0.28, cx + r * 0.52, cy + r * 0.28, sw, color);
            }
            "adb" => {
                // USB / debug bridge trident
                self.draw_line(cx, cy + r * 0.8, cx, cy - r * 0.72, sw, color);
                self.draw_line(cx, cy - r * 0.72, cx - r * 0.28, cy - r * 0.42, sw, color);
                self.draw_line(cx, cy - r * 0.72, cx + r * 0.28, cy - r * 0.42, sw, color);
                self.draw_line(cx, cy + r * 0.18, cx - r * 0.52, cy - r * 0.15, sw, color);
                self.fill_circle(cx - r * 0.56, cy - r * 0.20, sw * 0.9, color);
                self.draw_line(cx, cy + r * 0.35, cx + r * 0.52, cy + r * 0.02, sw, color);
                self.fill_rect(cx + r * 0.42, cy - r * 0.12, sw * 1.6, sw * 1.6, color);
            }
            "reboot" => {
                // Circular refresh arrow
                self.stroke_circle(cx, cy, r * 0.68, sw, color);
                self.draw_line(cx + r * 0.40, cy - r * 0.78, cx + r * 0.68, cy - r * 0.35, sw, color);
                self.draw_line(cx + r * 0.22, cy - r * 0.38, cx + r * 0.68, cy - r * 0.35, sw, color);
            }
            "power" => {
                // Power glyph
                self.stroke_circle(cx, cy + r * 0.12, r * 0.65, sw, color);
                self.draw_line(cx, cy - r * 0.85, cx, cy + r * 0.02, sw, color);
            }
            "home" => {
                self.draw_line(cx - r * 0.8, cy - r * 0.05, cx, cy - r * 0.78, sw, color);
                self.draw_line(cx + r * 0.8, cy - r * 0.05, cx, cy - r * 0.78, sw, color);
                self.stroke_rrect(cx - r * 0.55, cy - r * 0.08, r * 1.1, r * 0.88, r * 0.12, sw, color);
            }
            "folder" => {
                self.stroke_rrect(cx - r * 0.85, cy - r * 0.50, r * 1.70, r * 1.20, r * 0.20, sw, color);
                self.draw_line(cx - r * 0.82, cy - r * 0.50, cx - r * 0.25, cy - r * 0.75, sw, color);
                self.draw_line(cx - r * 0.25, cy - r * 0.75, cx + r * 0.12, cy - r * 0.50, sw, color);
            }
            "settings" => {
                self.stroke_circle(cx, cy, r * 0.42, sw, color);
                for k in 0..8 {
                    let ang = k as f32 * core::f32::consts::FRAC_PI_4;
                    self.draw_line(
                        cx + ang.cos() * r * 0.58,
                        cy + ang.sin() * r * 0.58,
                        cx + ang.cos() * r * 0.88,
                        cy + ang.sin() * r * 0.88,
                        sw * 1.05,
                        color,
                    );
                }
            }
            "check" => {
                self.draw_line(cx - r * 0.55, cy + r * 0.05, cx - r * 0.12, cy + r * 0.48, sw, color);
                self.draw_line(cx - r * 0.12, cy + r * 0.48, cx + r * 0.65, cy - r * 0.45, sw, color);
            }
            "chevron_right" => {
                self.draw_line(cx - r * 0.25, cy - r * 0.55, cx + r * 0.32, cy, sw, color);
                self.draw_line(cx + r * 0.32, cy, cx - r * 0.25, cy + r * 0.55, sw, color);
            }
            "chevron_down" => {
                self.draw_line(cx - r * 0.48, cy - r * 0.22, cx, cy + r * 0.28, sw, color);
                self.draw_line(cx, cy + r * 0.28, cx + r * 0.48, cy - r * 0.22, sw, color);
            }
            "lock" => {
                self.stroke_rrect(cx - r * 0.62, cy - r * 0.12, r * 1.24, r * 0.96, r * 0.22, sw, color);
                self.stroke_circle(cx, cy - r * 0.42, r * 0.38, sw, color);
            }
            "wifi" => {
                self.fill_circle(cx, cy + r * 0.55, sw * 0.9, color);
                self.draw_line(cx - r * 0.42, cy + r * 0.15, cx, cy - r * 0.05, sw, color);
                self.draw_line(cx + r * 0.42, cy + r * 0.15, cx, cy - r * 0.05, sw, color);
                self.draw_line(cx - r * 0.78, cy - r * 0.28, cx, cy - r * 0.60, sw, color);
                self.draw_line(cx + r * 0.78, cy - r * 0.28, cx, cy - r * 0.60, sw, color);
            }
            "warning" => {
                self.draw_line(cx, cy - r * 0.80, cx - r * 0.82, cy + r * 0.72, sw, color);
                self.draw_line(cx, cy - r * 0.80, cx + r * 0.82, cy + r * 0.72, sw, color);
                self.draw_line(cx - r * 0.82, cy + r * 0.72, cx + r * 0.82, cy + r * 0.72, sw, color);
                self.draw_line(cx, cy - r * 0.22, cx, cy + r * 0.22, sw, color);
                self.fill_circle(cx, cy + r * 0.48, sw * 0.65, color);
            }
            "search" => {
                // Magnifying glass with 45-degree handle
                let lc_x = cx - r * 0.16;
                let lc_y = cy - r * 0.16;
                let lr = r * 0.54;
                self.stroke_circle(lc_x, lc_y, lr, sw, color);
                let h0 = lr * 0.72;
                self.draw_line(lc_x + h0, lc_y + h0, cx + r * 0.80, cy + r * 0.80, sw * 1.15, color);
            }
            "globe" | "browser" => {
                // Sphere + equator + elliptical meridian
                let gr = r * 0.80;
                self.stroke_circle(cx, cy, gr, sw, color);
                self.draw_line(cx - gr, cy, cx + gr, cy, sw * 0.85, color);
                let segs = 24usize;
                let mut meridian = Vec::with_capacity(segs + 1);
                for i in 0..=segs {
                    let ang = (i as f32 / segs as f32) * core::f32::consts::TAU;
                    meridian.push((cx + ang.cos() * gr * 0.44, cy + ang.sin() * gr));
                }
                self.draw_polyline(&meridian, sw * 0.85, color);
            }
            _ => {
                self.stroke_circle(cx, cy, r * 0.62, sw, color);
            }
        }
    }
}

#[inline]
fn unpack_argb(argb: u32) -> (u8, u8, u8, u8) {
    (
        ((argb >> 24) & 0xFF) as u8,
        ((argb >> 16) & 0xFF) as u8,
        ((argb >> 8) & 0xFF) as u8,
        (argb & 0xFF) as u8,
    )
}

#[inline]
fn with_alpha(argb: u32, alpha: u8) -> u32 {
    (argb & 0x00FF_FFFF) | ((alpha as u32) << 24)
}

fn point_in_polygon(px: f32, py: f32, pts: &[(f32, f32)]) -> bool {
    let mut inside = false;
    let mut j = pts.len() - 1;
    for i in 0..pts.len() {
        let (xi, yi) = pts[i];
        let (xj, yj) = pts[j];
        let intersect = ((yi > py) != (yj > py))
            && (px < (xj - xi) * (py - yi) / ((yj - yi) + 1e-9) + xi);
        if intersect {
            inside = !inside;
        }
        j = i;
    }
    inside
}

fn transform_contour(norm: &[(f32, f32)], cx: f32, cy: f32, radius: f32) -> Vec<(f32, f32)> {
    norm.iter()
        .map(|&(nx, ny)| (cx + nx * radius, cy + ny * radius))
        .collect()
}

/// Compact 5x7 uppercase/lowercase/digit/symbol bitmap font.
fn glyph_5x7(ch: char) -> [u8; 7] {
    match ch.to_ascii_uppercase() {
        'A' => [0x0E, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11],
        'B' => [0x1E, 0x11, 0x11, 0x1E, 0x11, 0x11, 0x1E],
        'C' => [0x0E, 0x11, 0x10, 0x10, 0x10, 0x11, 0x0E],
        'D' => [0x1C, 0x12, 0x11, 0x11, 0x11, 0x12, 0x1C],
        'E' => [0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x1F],
        'F' => [0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x10],
        'G' => [0x0E, 0x11, 0x10, 0x17, 0x11, 0x11, 0x0F],
        'H' => [0x11, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11],
        'I' => [0x0E, 0x04, 0x04, 0x04, 0x04, 0x04, 0x0E],
        'J' => [0x07, 0x02, 0x02, 0x02, 0x12, 0x12, 0x0C],
        'K' => [0x11, 0x12, 0x14, 0x18, 0x14, 0x12, 0x11],
        'L' => [0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x1F],
        'M' => [0x11, 0x1B, 0x15, 0x15, 0x11, 0x11, 0x11],
        'N' => [0x11, 0x19, 0x15, 0x13, 0x11, 0x11, 0x11],
        'O' => [0x0E, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E],
        'P' => [0x1E, 0x11, 0x11, 0x1E, 0x10, 0x10, 0x10],
        'Q' => [0x0E, 0x11, 0x11, 0x11, 0x15, 0x12, 0x0D],
        'R' => [0x1E, 0x11, 0x11, 0x1E, 0x14, 0x12, 0x11],
        'S' => [0x0F, 0x10, 0x10, 0x0E, 0x01, 0x01, 0x1E],
        'T' => [0x1F, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04],
        'U' => [0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E],
        'V' => [0x11, 0x11, 0x11, 0x11, 0x11, 0x0A, 0x04],
        'W' => [0x11, 0x11, 0x11, 0x15, 0x15, 0x1B, 0x11],
        'X' => [0x11, 0x11, 0x0A, 0x04, 0x0A, 0x11, 0x11],
        'Y' => [0x11, 0x11, 0x0A, 0x04, 0x04, 0x04, 0x04],
        'Z' => [0x1F, 0x01, 0x02, 0x04, 0x08, 0x10, 0x1F],
        '0' => [0x0E, 0x11, 0x13, 0x15, 0x19, 0x11, 0x0E],
        '1' => [0x04, 0x0C, 0x04, 0x04, 0x04, 0x04, 0x0E],
        '2' => [0x0E, 0x11, 0x01, 0x06, 0x08, 0x10, 0x1F],
        '3' => [0x1E, 0x01, 0x01, 0x0E, 0x01, 0x01, 0x1E],
        '4' => [0x02, 0x06, 0x0A, 0x12, 0x1F, 0x02, 0x02],
        '5' => [0x1F, 0x10, 0x1E, 0x01, 0x01, 0x11, 0x0E],
        '6' => [0x06, 0x08, 0x10, 0x1E, 0x11, 0x11, 0x0E],
        '7' => [0x1F, 0x01, 0x02, 0x04, 0x08, 0x08, 0x08],
        '8' => [0x0E, 0x11, 0x11, 0x0E, 0x11, 0x11, 0x0E],
        '9' => [0x0E, 0x11, 0x11, 0x0F, 0x01, 0x02, 0x0C],
        '.' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x0C, 0x0C],
        ',' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x08],
        ':' => [0x00, 0x0C, 0x0C, 0x00, 0x0C, 0x0C, 0x00],
        '-' => [0x00, 0x00, 0x00, 0x1F, 0x00, 0x00, 0x00],
        '+' => [0x00, 0x04, 0x04, 0x1F, 0x04, 0x04, 0x00],
        '/' => [0x01, 0x02, 0x02, 0x04, 0x08, 0x08, 0x10],
        '%' => [0x19, 0x19, 0x02, 0x04, 0x08, 0x13, 0x13],
        '(' => [0x02, 0x04, 0x08, 0x08, 0x08, 0x04, 0x02],
        ')' => [0x08, 0x04, 0x02, 0x02, 0x02, 0x04, 0x08],
        '&' => [0x0C, 0x12, 0x14, 0x08, 0x15, 0x12, 0x0D],
        '|' => [0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04],
        '>' => [0x10, 0x08, 0x04, 0x02, 0x04, 0x08, 0x10],
        '<' => [0x02, 0x04, 0x08, 0x10, 0x08, 0x04, 0x02],
        '_' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x1F],
        '=' => [0x00, 0x00, 0x1F, 0x00, 0x1F, 0x00, 0x00],
        '*' => [0x00, 0x04, 0x15, 0x0E, 0x15, 0x04, 0x00],
        '[' => [0x0E, 0x08, 0x08, 0x08, 0x08, 0x08, 0x0E],
        ']' => [0x0E, 0x02, 0x02, 0x02, 0x02, 0x02, 0x0E],
        '@' => [0x0E, 0x11, 0x17, 0x15, 0x17, 0x10, 0x0E],
        '#' => [0x0A, 0x0A, 0x1F, 0x0A, 0x1F, 0x0A, 0x0A],
        '!' => [0x04, 0x04, 0x04, 0x04, 0x04, 0x00, 0x04],
        '?' => [0x0E, 0x11, 0x01, 0x06, 0x04, 0x00, 0x04],
        ';' => [0x00, 0x04, 0x04, 0x00, 0x04, 0x04, 0x08],
        '\'' => [0x04, 0x04, 0x08, 0x00, 0x00, 0x00, 0x00],
        '"' => [0x0A, 0x0A, 0x0A, 0x00, 0x00, 0x00, 0x00],
        '\\' => [0x10, 0x08, 0x08, 0x04, 0x02, 0x02, 0x01],
        '~' => [0x00, 0x00, 0x08, 0x15, 0x02, 0x00, 0x00],
        '$' => [0x04, 0x0F, 0x14, 0x0E, 0x05, 0x1E, 0x04],
        _ => [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
    }
}

// ============================================================================
// 5. Spring Physics Simulation & Reversal Audit (0..600ms + 80ms Reversal)
// ============================================================================

#[derive(Clone, Debug)]
struct SpringAuditResult {
    name: &'static str,
    scheme: &'static str,
    kind: &'static str,
    stiffness: f32,
    damping_ratio: f32,
    step_samples: Vec<(f32, f32)>,
    reversal_samples: Vec<(f32, f32)>,
    settle_ms: f32,
    peak_value: f32,
    overshoot_pct: f32,
    reversal_peak: f32,
    reversal_settle_ms: f32,
}

fn simulate_spring(params: SpringParams) -> SpringAuditResult {
    let dt = 0.001f32; // 1 ms precision sub-step
    let total_ms = 600usize;
    let c = 2.0 * params.damping_ratio * params.stiffness.sqrt();

    // 1) Standard step 0.0 -> 1.0
    let mut x = 0.0f32;
    let mut v = 0.0f32;
    let mut step_samples = Vec::with_capacity(total_ms + 1);
    let mut peak_value = 0.0f32;
    let mut settle_ms = total_ms as f32;
    let mut settled_streak = 0u32;

    for ms in 0..=total_ms {
        step_samples.push((ms as f32, x));
        if x > peak_value {
            peak_value = x;
        }
        if (x - 1.0).abs() <= 0.001 && v.abs() <= 0.01 {
            settled_streak += 1;
            if settled_streak == 5 && settle_ms == total_ms as f32 {
                settle_ms = (ms.saturating_sub(4)) as f32;
            }
        } else {
            settled_streak = 0;
        }
        let a = -params.stiffness * (x - 1.0) - c * v;
        v += a * dt;
        x += v * dt;
    }

    // 2) 80ms mid-flight reversal: target 1.0 for 0..80ms, then target 0.0 preserving velocity!
    let mut rx = 0.0f32;
    let mut rv = 0.0f32;
    let mut reversal_samples = Vec::with_capacity(total_ms + 1);
    let mut reversal_peak = 0.0f32;
    let mut reversal_settle_ms = total_ms as f32;
    let mut rev_streak = 0u32;

    for ms in 0..=total_ms {
        reversal_samples.push((ms as f32, rx));
        if rx > reversal_peak {
            reversal_peak = rx;
        }
        let target = if ms < 80 { 1.0 } else { 0.0 };
        if ms >= 80 && (rx - target).abs() <= 0.001 && rv.abs() <= 0.01 {
            rev_streak += 1;
            if rev_streak == 5 && reversal_settle_ms == total_ms as f32 {
                reversal_settle_ms = (ms.saturating_sub(4)) as f32;
            }
        } else {
            rev_streak = 0;
        }
        let a = -params.stiffness * (rx - target) - c * rv;
        rv += a * dt;
        rx += rv * dt;
    }

    SpringAuditResult {
        name: params.name,
        scheme: params.scheme,
        kind: params.kind,
        stiffness: params.stiffness,
        damping_ratio: params.damping_ratio,
        step_samples,
        reversal_samples,
        settle_ms,
        peak_value,
        overshoot_pct: ((peak_value - 1.0).max(0.0)) * 100.0,
        reversal_peak,
        reversal_settle_ms,
    }
}

// ============================================================================
// 6. High-Resolution Screenshot Renderers (6 Audit PNGs)
// ============================================================================

const PHONE_W: u32 = 540;
const PHONE_H: u32 = 1200;
const GALLERY_W: u32 = 1080;
const GALLERY_H: u32 = 720;

const RECOVERY_ITEMS: [(&str, &str, &str); 5] = [
    ("Install OTA", "Flash signed zip / payload.bin", "install"),
    ("Wipe", "Format data, Dalvik & cache", "wipe"),
    ("Backup", "Snapshot boot, dtbo & EFS", "backup"),
    ("Terminal", "Interactive root recovery shell", "terminal"),
    ("ADB", "Sideload & USB debugging bridge", "adb"),
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NavMode {
    Gesture,
    ThreeButton,
}

impl NavMode {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            NavMode::Gesture => "gesture",
            NavMode::ThreeButton => "three_button",
        }
    }
}

/// Unified stateful Pulih Recovery UI model shared by BOTH headless PNG audit AND live localhost debugger.
#[derive(Clone, Debug)]
struct PulihState {
    system: UiSystem,
    mode: UiMode,
    nav_mode: NavMode,
    recents_open: bool,
    /// 0=Home, 1=Files, 2=Chrome Browser, 3=Shell, 4=Settings, 5=OTA Flash, 6=Wipe, 7=Backup, 8=ADB
    screen: usize,
    fm: pulih_files::PulihFileManager,
    browser: browser_engine::PulihBrowser,
    wipe: ui_recovery_screens::WipeState,
    backup: ui_recovery_screens::BackupState,
    adb: ui_recovery_screens::AdbState,
    pressed_group_idx: usize,
    selected_action: usize,
    switch_avb: bool,
    switch_slot_b: bool,
    switch_automount: bool,
    slider_val: f32,
    wavy_progress: f32,
    sheet_open: bool,
    show_hitboxes: bool,
    morph_t: f32,
    anim_time: f32,
    transition_t: f32,
    ripple_x: f32,
    ripple_y: f32,
    ripple_t: f32,
    back_edge: i8,
    back_pull: f32,
    back_y: f32,
    last_tick_ms: u64,
    last_action: String,
    last_hit_id: String,
    last_render_us: u64,
    trace_log: Vec<String>,
}

impl PulihState {
    fn preset_m3e_dark() -> Self {
        Self {
            system: UiSystem::M3Expressive,
            mode: UiMode::Dark,
            nav_mode: NavMode::Gesture,
            recents_open: false,
            screen: 0,
            fm: pulih_files::PulihFileManager::new(),
            browser: browser_engine::PulihBrowser::new(),
            wipe: ui_recovery_screens::WipeState::default(),
            backup: ui_recovery_screens::BackupState::default(),
            adb: ui_recovery_screens::AdbState::default(),
            pressed_group_idx: 1,
            selected_action: 0,
            switch_avb: true,
            switch_slot_b: false,
            switch_automount: true,
            slider_val: 0.72,
            wavy_progress: 0.68,
            sheet_open: false,
            show_hitboxes: false,
            morph_t: 0.35,
            anim_time: 0.0,
            transition_t: 1.0,
            ripple_x: 0.0,
            ripple_y: 0.0,
            ripple_t: 1.0,
            back_edge: 0,
            back_pull: 0.0,
            back_y: 600.0,
            last_tick_ms: 0,
            last_action: "Ready (M3E Dark Home)".to_string(),
            last_hit_id: "none".to_string(),
            last_render_us: 0,
            trace_log: vec![
                "[init] Pulih Recovery Pure-Rust Framebuffer (540x1200 RGBA)".to_string(),
                "[init] Preset: M3Expressive / Dark | Screen: Home".to_string(),
            ],
        }
    }

    fn preset_m3e_light() -> Self {
        let mut s = Self::preset_m3e_dark();
        s.mode = UiMode::Light;
        s.screen = 5;
        s.sheet_open = true;
        s.wavy_progress = 0.64;
        s.last_action = "Ready (M3E Light OTA)".to_string();
        s
    }

    fn preset_ios_dark() -> Self {
        let mut s = Self::preset_m3e_dark();
        s.system = UiSystem::IosStyle;
        s.mode = UiMode::Dark;
        s.screen = 0;
        s.last_action = "Ready (iOS Dark Home)".to_string();
        s
    }

    fn preset_ios_light() -> Self {
        let mut s = Self::preset_ios_dark();
        s.mode = UiMode::Light;
        s.last_action = "Ready (iOS Light Home)".to_string();
        s
    }

    fn push_trace(&mut self, msg: impl Into<String>) {
        self.trace_log.push(msg.into());
        if self.trace_log.len() > 24 {
            let drain = self.trace_log.len() - 24;
            self.trace_log.drain(0..drain);
        }
    }

    fn screen_name(&self) -> &'static str {
        match self.screen {
            0 => "Home",
            1 => "Files",
            2 => "Browser",
            3 => "Shell",
            4 => "Settings",
            5 => "OTA Flash",
            6 => "Wipe",
            7 => "Backup",
            8 => "ADB",
            _ => "Home",
        }
    }
}

fn draw_m3e_bottom_toolbar(
    c: &mut Canvas,
    hb: &mut HitBoxRegistry,
    p: &Palette,
    active_screen: usize,
    nav_mode: NavMode,
) {
    let (tb_y, tb_h, btn_pad, fab_r) = if nav_mode == NavMode::ThreeButton {
        (1058.0, 80.0, 10.0, 26.0)
    } else {
        (1074.0, 84.0, 12.0, 28.0)
    };
    let pill_r = tb_h * 0.5;
    c.fill_rrect(36.0, tb_y, 376.0, tb_h, pill_r, p.surface_container_highest);
    let tb_icons = ["home", "folder", "globe", "settings"];
    let active_tab = match active_screen { 0 => 0, 1 => 1, 2 => 2, 4 => 3, _ => 99 };
    for (idx, ic) in tb_icons.iter().enumerate() {
        let bx = 54.0 + idx as f32 * 88.0;
        let active = idx == active_tab;
        let (bg, fg) = if active {
            (p.primary_container, p.on_primary_container)
        } else {
            (p.surface_container_high, p.on_surface_variant)
        };
        c.fill_rrect(bx, tb_y + btn_pad, 76.0, 60.0, 30.0, bg);
        c.draw_icon(ic, bx + 38.0, tb_y + tb_h * 0.5, 28.0, fg);
        hb.register(format!("toolbar_btn_{idx}"), 0, bx, tb_y + btn_pad, 76.0, 60.0);
    }
    // Companion vibrant FAB
    c.fill_rrect(424.0, tb_y, 84.0, tb_h, fab_r, p.primary);
    c.draw_icon("install", 466.0, tb_y + tb_h * 0.5, 34.0, p.on_primary);
    hb.register("toolbar_fab", 0, 424.0, tb_y, 84.0, tb_h);
}

fn draw_ios_bottom_bar(
    c: &mut Canvas,
    hb: &mut HitBoxRegistry,
    p: &Palette,
    active_screen: usize,
    nav_mode: NavMode,
) {
    let is_3btn = nav_mode == NavMode::ThreeButton;
    let bar_y = if is_3btn { 1062.0 } else { 1076.0 };
    let bar_h = if is_3btn { 84.0 } else { 124.0 };
    c.fill_rect(0.0, bar_y, PHONE_W as f32, bar_h, with_alpha(p.surface_container, 232));
    c.fill_rect(0.0, bar_y, PHONE_W as f32, 1.0, p.outline_variant);
    let tabs = [("Home", "home"), ("Files", "folder"), ("Browser", "globe"), ("Settings", "settings")];
    let active_tab = match active_screen { 0 => 0, 1 => 1, 2 => 2, 4 => 3, _ => 99 };
    let tab_w = PHONE_W as f32 / tabs.len() as f32;
    for (idx, (label, icon)) in tabs.iter().enumerate() {
        let tx = idx as f32 * tab_w;
        let fg = if idx == active_tab { p.primary } else { p.on_surface_variant };
        if is_3btn {
            c.draw_icon(icon, tx + tab_w * 0.5, bar_y + 30.0, 26.0, fg);
            c.draw_text(tx + tab_w * 0.5, bar_y + 56.0, label, 1.45, fg, Align::Center);
            hb.register(format!("ios_tab_{idx}"), 0, tx + 6.0, bar_y + 6.0, tab_w - 12.0, 72.0);
        } else {
            c.draw_icon(icon, tx + tab_w * 0.5, bar_y + 38.0, 28.0, fg);
            c.draw_text(tx + tab_w * 0.5, bar_y + 66.0, label, 1.5, fg, Align::Center);
            hb.register(format!("ios_tab_{idx}"), 0, tx + 6.0, bar_y + 8.0, tab_w - 12.0, 80.0);
        }
    }
    if !is_3btn {
        c.fill_rrect(192.0, 1176.0, 156.0, 6.0, 3.0, p.on_surface_variant);
    }
}

fn draw_three_button_navbar(c: &mut Canvas, hb: &mut HitBoxRegistry, p: &Palette, st: &PulihState) {
    c.fill_rect(0.0, 1148.0, PHONE_W as f32, 52.0, p.surface_container_low);
    c.fill_rect(0.0, 1148.0, PHONE_W as f32, 1.0, p.outline_variant);

    let cy = 1174.0;
    // Left: Back triangle (<)
    let back_cx = 108.0;
    let back_pts = [
        (back_cx + 7.5, cy - 9.0),
        (back_cx - 8.5, cy),
        (back_cx + 7.5, cy + 9.0),
        (back_cx + 7.5, cy - 9.0),
    ];
    c.draw_polyline(&back_pts, 2.4, p.on_surface_variant);
    hb.register("nav3_back", 0, 40.0, 1152.0, 136.0, 44.0);

    // Center: Home circle (O)
    let home_cx = 270.0;
    c.stroke_circle(home_cx, cy, 9.5, 2.4, p.on_surface);
    hb.register("nav3_home", 0, 202.0, 1152.0, 136.0, 44.0);

    // Right: Recents rounded square ([])
    let rec_cx = 432.0;
    let rec_fg = if st.recents_open {
        c.fill_rrect(392.0, 1156.0, 80.0, 36.0, 18.0, p.primary_container);
        p.on_primary_container
    } else {
        p.on_surface_variant
    };
    c.stroke_rrect(rec_cx - 9.0, cy - 9.0, 18.0, 18.0, 4.0, 2.4, rec_fg);
    hb.register("nav3_recents", 0, 364.0, 1152.0, 136.0, 44.0);
}

fn draw_recents_overlay(c: &mut Canvas, hb: &mut HitBoxRegistry, p: &Palette, st: &PulihState) {
    c.fill_rect(0.0, 0.0, PHONE_W as f32, 1144.0, with_alpha(p.scrim, 180));
    c.fill_rrect(20.0, 120.0, 500.0, 996.0, 28.0, p.surface_container_low);
    c.stroke_rrect(20.0, 120.0, 500.0, 996.0, 28.0, 1.2, p.outline_variant);

    c.draw_text(42.0, 148.0, "RECENT APPS", 2.2, p.on_surface, Align::Left);
    c.draw_text(42.0, 180.0, "TAP A CARD TO SWITCH SCREEN", 1.4, p.on_surface_variant, Align::Left);

    let apps: [(&str, &str); 9] = [
        ("Home", "home"),
        ("Files", "folder"),
        ("Browser", "globe"),
        ("Shell", "terminal"),
        ("Settings", "settings"),
        ("OTA Flash", "install"),
        ("Wipe", "wipe"),
        ("Backup", "backup"),
        ("ADB", "adb"),
    ];
    let col_w = 146.0;
    let col_gap = 15.0;
    let row_h = 236.0;
    let row_gap = 16.0;
    for (idx, (title, icon)) in apps.iter().enumerate() {
        let col = (idx % 3) as f32;
        let row = (idx / 3) as f32;
        let cx = 36.0 + col * (col_w + col_gap);
        let cy = 224.0 + row * (row_h + row_gap);
        let active = idx == st.screen;
        let (card_bg, title_fg) = if active {
            (p.primary_container, p.on_primary_container)
        } else {
            (p.surface_container_high, p.on_surface)
        };
        c.fill_rrect(cx, cy, col_w, row_h, 22.0, card_bg);
        if active {
            c.stroke_rrect(cx, cy, col_w, row_h, 22.0, 2.0, p.primary);
        } else {
            c.stroke_rrect(cx, cy, col_w, row_h, 22.0, 1.0, p.outline_variant);
        }
        c.fill_rrect(cx + 12.0, cy + 14.0, col_w - 24.0, 134.0, 14.0, p.surface);
        c.draw_icon(icon, cx + col_w * 0.5, cy + 81.0, 38.0, if active { p.primary } else { p.on_surface_variant });
        c.draw_text(cx + col_w * 0.5, cy + 166.0, title, 1.65, title_fg, Align::Center);
        let badge = if active { "ACTIVE" } else { "OPEN" };
        c.draw_text(cx + col_w * 0.5, cy + 198.0, badge, 1.2, if active { p.primary } else { p.on_surface_variant }, Align::Center);
        hb.register(format!("recents_scr_{idx}"), 1, cx, cy, col_w, row_h);
    }

    c.fill_rrect(36.0, 1020.0, 468.0, 64.0, 32.0, p.primary);
    c.draw_text(270.0, 1044.0, "CLOSE", 2.0, p.on_primary, Align::Center);
    hb.register("recents_close", 1, 36.0, 1020.0, 468.0, 64.0);
}

fn draw_ota_modal_sheet(c: &mut Canvas, hb: &mut HitBoxRegistry, p: &Palette, st: &PulihState) {
    c.fill_rect(0.0, 650.0, PHONE_W as f32, 550.0, with_alpha(p.scrim, 72));
    c.fill_rrect_corners(0.0, 690.0, PHONE_W as f32, 510.0, [36.0, 36.0, 0.0, 0.0], p.surface_container_low);
    c.fill_rrect(236.0, 712.0, 68.0, 7.0, 3.5, p.outline_variant);
    c.draw_text(32.0, 748.0, "CONFIRM OTA FLASH", 2.6, p.on_surface, Align::Left);
    c.draw_text(32.0, 784.0, "PACKAGE: YASVARA-16.0-ONYX.ZIP", 1.7, p.on_surface_variant, Align::Left);

    c.fill_rrect(28.0, 822.0, 484.0, 178.0, 24.0, p.surface_container);
    let slot_txt = if st.switch_slot_b {
        "TARGET SLOT: SLOT B (FORCED)"
    } else {
        "TARGET SLOT: SLOT B (INACTIVE)"
    };
    let avb_txt = if st.switch_avb {
        "AVB SIGNATURE: VALID RSA-4096"
    } else {
        "AVB SIGNATURE: BYPASSED (WARN)"
    };
    c.draw_text(48.0, 846.0, slot_txt, 1.8, p.on_surface, Align::Left);
    c.draw_text(48.0, 884.0, "PAYLOAD SIZE: 2.18 GB (ZSTD)", 1.8, p.on_surface, Align::Left);
    c.draw_text(48.0, 922.0, avb_txt, 1.8, if st.switch_avb { p.primary } else { p.error }, Align::Left);
    c.draw_text(48.0, 960.0, "WIPE USERDATA: NO (DIRTY FLASH)", 1.8, p.on_surface_variant, Align::Left);

    c.fill_rrect(28.0, 1036.0, 232.0, 66.0, 33.0, p.surface_container_highest);
    c.draw_text(144.0, 1061.0, "CANCEL", 2.1, p.on_surface, Align::Center);
    hb.register("sheet_cancel", 1, 28.0, 1036.0, 232.0, 66.0);

    c.fill_rrect(280.0, 1036.0, 232.0, 66.0, 33.0, p.primary);
    c.draw_text(396.0, 1061.0, "FLASH NOW", 2.1, p.on_primary, Align::Center);
    hb.register("sheet_confirm", 1, 280.0, 1036.0, 232.0, 66.0);
}

fn render_m3e_home(c: &mut Canvas, hb: &mut HitBoxRegistry, p: &Palette, st: &PulihState) {
    // Status bar
    c.draw_text(28.0, 22.0, "09:30", 2.0, p.on_surface, Align::Left);
    let slot_status = if st.switch_slot_b { "SLOT B | 94%" } else { "SLOT A | 94%" };
    c.draw_text(512.0, 22.0, slot_status, 1.8, p.on_surface_variant, Align::Right);

    // Top App Bar
    c.fill_rrect(20.0, 56.0, 500.0, 76.0, 28.0, p.surface_container);
    c.draw_text(42.0, 76.0, "PULIH RECOVERY", 2.6, p.on_surface, Align::Left);
    c.draw_text(42.0, 106.0, "YASVARA OS | POCO F7 ONYX", 1.5, p.on_surface_variant, Align::Left);
    c.fill_rrect(406.0, 72.0, 98.0, 40.0, 20.0, p.primary_container);
    c.draw_text(455.0, 86.0, "M3E", 2.0, p.on_primary_container, Align::Center);
    hb.register("top_app_bar_mode_badge", 0, 406.0, 72.0, 98.0, 40.0);

    // Status Chips row
    let chips = [
        (if st.switch_avb { "AVB OK" } else { "AVB OFF" }, p.primary_container, p.on_primary_container),
        (if st.switch_slot_b { "SLOT B" } else { "SLOT A" }, p.secondary_container, p.on_secondary_container),
        ("F2FS", p.tertiary_container, p.on_tertiary_container),
        ("34C", p.surface_container_high, p.on_surface),
    ];
    let mut cx = 20.0;
    for (idx, (label, bg, fg)) in chips.iter().enumerate() {
        let cw = 117.0;
        c.fill_rrect(cx, 148.0, cw, 40.0, 14.0, *bg);
        c.draw_text(cx + cw * 0.5, 162.0, label, 1.8, *fg, Align::Center);
        hb.register(format!("status_chip_{idx}"), 0, cx, 148.0, cw, 40.0);
        cx += cw + 10.6;
    }

    // M3E ButtonGroup with dynamic +15% expansion on pressed_group_idx
    c.draw_text(24.0, 208.0, "QUICK POWER", 1.5, p.on_surface_variant, Align::Left);
    let items = [("Reboot", "reboot"), ("Fastboot", "adb"), ("Power", "power")];
    let mut bx = 20.0;
    for (idx, (label, icon)) in items.iter().enumerate() {
        let pressed = idx == st.pressed_group_idx;
        let bw = if pressed { 184.0 } else { 148.0 };
        let radii = if pressed {
            [18.0, 18.0, 18.0, 18.0]
        } else if idx == 0 {
            [26.0, 10.0, 10.0, 26.0]
        } else if idx == 2 {
            [10.0, 26.0, 26.0, 10.0]
        } else {
            [10.0, 10.0, 10.0, 10.0]
        };
        let (bg, fg) = if pressed {
            (p.primary, p.on_primary)
        } else {
            (p.surface_container_high, p.on_surface)
        };
        c.fill_rrect_corners(bx, 232.0, bw, 60.0, radii, bg);
        c.draw_icon(icon, bx + 26.0, 262.0, 24.0, fg);
        c.draw_text(bx + 46.0, 255.0, label, 1.9, fg, Align::Left);
        hb.register(format!("button_group_{idx}"), 0, bx, 232.0, bw, 60.0);
        bx += bw + 10.0;
    }

    // SegmentedListItem cards (5 Pulih actions)
    c.draw_text(24.0, 314.0, "RECOVERY ACTIONS", 1.5, p.on_surface_variant, Align::Left);
    let mut ly = 338.0;
    let item_h = 104.0;
    let item_gap = 6.0;
    for (idx, (title, subtitle, icon)) in RECOVERY_ITEMS.iter().enumerate() {
        let selected = idx == st.selected_action;
        let radii = if idx == 0 {
            [28.0, 28.0, 8.0, 8.0]
        } else if idx + 1 == RECOVERY_ITEMS.len() {
            [8.0, 8.0, 28.0, 28.0]
        } else {
            [8.0, 8.0, 8.0, 8.0]
        };
        let card_bg = if selected { p.surface_container_high } else { p.surface_container };
        let icon_bg = if selected { p.primary_container } else { p.secondary_container };
        let icon_fg = if selected { p.on_primary_container } else { p.on_secondary_container };
        c.fill_rrect_corners(20.0, ly, 500.0, item_h, radii, card_bg);
        c.fill_rrect(38.0, ly + 22.0, 60.0, 60.0, 20.0, icon_bg);
        c.draw_icon(icon, 68.0, ly + 52.0, 30.0, icon_fg);
        c.draw_text(116.0, ly + 30.0, title, 2.3, p.on_surface, Align::Left);
        c.draw_text(116.0, ly + 62.0, subtitle, 1.5, p.on_surface_variant, Align::Left);
        c.draw_icon("chevron_right", 492.0, ly + 52.0, 22.0, p.on_surface_variant);
        hb.register(format!("segmented_item_{idx}"), 0, 20.0, ly, 500.0, item_h);
        ly += item_h + item_gap;
    }

    // LoadingIndicator morph card
    let load_y = 898.0;
    c.fill_rrect(20.0, load_y, 500.0, 128.0, 28.0, p.surface_container_high);
    let (from_s, to_s) = core_bridge::morph_endpoints();
    let morph_pts = transform_contour(&core_bridge::sample_morph_points(from_s, to_s, st.morph_t, 64), 84.0, load_y + 64.0, 36.0);
    c.fill_polygon(&morph_pts, p.primary);
    c.draw_text(142.0, load_y + 34.0, "SYSTEM INTEGRITY CHECK", 2.0, p.on_surface, Align::Left);
    let morph_lbl = format!("LOADING INDICATOR MORPH (T={:.2})", st.morph_t);
    c.draw_text(142.0, load_y + 64.0, &morph_lbl, 1.45, p.on_surface_variant, Align::Left);
    c.draw_wavy_progress_phase(142.0, load_y + 98.0, 346.0, st.wavy_progress, st.anim_time * 4.0, p.primary, p.surface_container_highest);
    hb.register("loading_indicator_card", 0, 20.0, load_y, 500.0, 128.0);

    draw_m3e_bottom_toolbar(c, hb, p, 0, st.nav_mode);
}

fn render_m3e_ota_components(c: &mut Canvas, hb: &mut HitBoxRegistry, p: &Palette, st: &PulihState) {
    c.draw_text(28.0, 22.0, "09:30", 2.0, p.on_surface, Align::Left);
    let mode_lbl = if matches!(st.mode, UiMode::Light) { "M3E LIGHT | 94%" } else { "M3E DARK | 94%" };
    c.draw_text(512.0, 22.0, mode_lbl, 1.8, p.on_surface_variant, Align::Right);
    c.fill_rrect(20.0, 56.0, 500.0, 72.0, 26.0, p.surface_container);
    c.draw_text(42.0, 78.0, "OTA FLASH", 2.5, p.on_surface, Align::Left);
    c.fill_rrect(404.0, 72.0, 100.0, 40.0, 20.0, p.primary_container);
    c.draw_text(454.0, 86.0, if matches!(st.mode, UiMode::Light) { "LIGHT" } else { "DARK" }, 1.8, p.on_primary_container, Align::Center);
    hb.register("light_header_badge", 0, 404.0, 72.0, 100.0, 40.0);

    // Switches Card
    c.fill_rrect(20.0, 146.0, 500.0, 152.0, 26.0, p.surface_container);
    c.draw_text(42.0, 168.0, "FLASH OPTIONS", 1.7, p.on_surface_variant, Align::Left);

    // Switch 1: AVB
    c.draw_text(42.0, 208.0, "VERIFY AVB SIGNATURES", 1.9, p.on_surface, Align::Left);
    if st.switch_avb {
        c.fill_rrect(418.0, 196.0, 80.0, 42.0, 21.0, p.primary);
        c.fill_circle(476.0, 217.0, 16.0, p.on_primary);
        c.draw_icon("check", 476.0, 217.0, 18.0, p.primary);
    } else {
        c.fill_rrect(418.0, 196.0, 80.0, 42.0, 21.0, p.surface_container_highest);
        c.stroke_rrect(418.0, 196.0, 80.0, 42.0, 21.0, 2.5, p.outline);
        c.fill_circle(440.0, 217.0, 12.0, p.outline);
    }
    hb.register("switch_avb_on", 0, 418.0, 196.0, 80.0, 42.0);

    // Switch 2: Slot B
    c.draw_text(42.0, 258.0, "FORCE SLOT B FALLBACK", 1.9, p.on_surface, Align::Left);
    if st.switch_slot_b {
        c.fill_rrect(418.0, 246.0, 80.0, 42.0, 21.0, p.primary);
        c.fill_circle(476.0, 267.0, 16.0, p.on_primary);
        c.draw_icon("check", 476.0, 267.0, 18.0, p.primary);
    } else {
        c.fill_rrect(418.0, 246.0, 80.0, 42.0, 21.0, p.surface_container_highest);
        c.stroke_rrect(418.0, 246.0, 80.0, 42.0, 21.0, 2.5, p.outline);
        c.fill_circle(440.0, 267.0, 12.0, p.outline);
    }
    hb.register("switch_slot_off", 0, 418.0, 246.0, 80.0, 42.0);

    // Slider + Wavy Progress Card
    c.fill_rrect(20.0, 314.0, 500.0, 196.0, 26.0, p.surface_container);
    c.draw_text(42.0, 336.0, "DISPLAY BRIGHTNESS SLIDER", 1.7, p.on_surface_variant, Align::Left);
    let pct_txt = format!("{}%", (st.slider_val * 100.0).round() as u32);
    c.draw_text(496.0, 336.0, &pct_txt, 1.9, p.primary, Align::Right);
    let sx = 42.0;
    let sw = 456.0;
    let sy = 382.0;
    let handle_x = sx + sw * st.slider_val.clamp(0.05, 0.95);
    c.fill_rrect(sx, sy - 9.0, (handle_x - sx - 8.0).max(16.0), 18.0, 9.0, p.primary);
    c.fill_rrect(handle_x + 8.0, sy - 9.0, (sx + sw - handle_x - 8.0).max(16.0), 18.0, 9.0, p.secondary_container);
    c.fill_rrect(handle_x - 3.5, sy - 24.0, 7.0, 48.0, 3.5, p.primary);
    hb.register("brightness_slider", 0, sx, sy - 24.0, sw, 48.0);

    // Wavy progress bar
    c.draw_text(42.0, 434.0, "WAVY OTA VERIFICATION", 1.7, p.on_surface_variant, Align::Left);
    let wavy_txt = format!("{}%", (st.wavy_progress * 100.0).round() as u32);
    c.draw_text(496.0, 434.0, &wavy_txt, 1.9, p.primary, Align::Right);
    c.draw_wavy_progress_phase(42.0, 476.0, 456.0, st.wavy_progress, st.anim_time * 4.0, p.primary, p.surface_container_highest);

    // SplitButton Row
    c.draw_text(24.0, 528.0, "INSTALL ACTION", 1.6, p.on_surface_variant, Align::Left);
    c.fill_rrect_corners(20.0, 554.0, 404.0, 66.0, [33.0, 8.0, 8.0, 33.0], p.primary);
    c.draw_icon("install", 62.0, 587.0, 28.0, p.on_primary);
    c.draw_text(92.0, 578.0, "INSTALL YASVARA OTA", 2.1, p.on_primary, Align::Left);
    hb.register("split_button_leading", 0, 20.0, 554.0, 404.0, 66.0);

    c.fill_rrect_corners(432.0, 554.0, 88.0, 66.0, [8.0, 33.0, 33.0, 8.0], p.primary);
    c.draw_icon("chevron_down", 476.0, 587.0, 28.0, p.on_primary);
    hb.register("split_button_trailing", 0, 432.0, 554.0, 88.0, 66.0);

    if st.sheet_open {
        draw_ota_modal_sheet(c, hb, p, st);
    } else {
        // Quick OTA package list when sheet is closed
        c.fill_rrect(20.0, 650.0, 500.0, 384.0, 26.0, p.surface_container);
        c.draw_text(42.0, 676.0, "/SDCARD/DOWNLOADS (TAP INSTALL)", 1.6, p.on_surface_variant, Align::Left);
        let pkgs = [
            ("YASVARA-16.0-ONYX.ZIP", "2.18 GB | ZSTD | RSA-4096"),
            ("MAGISK-28.1.APK", "11.4 MB | ROOT MODULE"),
            ("KERNEL-SU-NEXT-ONYX.ZIP", "24.8 MB | GKI 6.6"),
        ];
        for (i, (name, meta)) in pkgs.iter().enumerate() {
            let py = 720.0 + i as f32 * 96.0;
            c.fill_rrect(36.0, py, 468.0, 82.0, 18.0, if i == 0 { p.surface_container_high } else { p.surface_container_low });
            c.draw_icon("folder", 66.0, py + 41.0, 24.0, p.primary);
            c.draw_text(96.0, py + 22.0, name, 1.85, p.on_surface, Align::Left);
            c.draw_text(96.0, py + 50.0, meta, 1.4, p.on_surface_variant, Align::Left);
            hb.register(format!("ota_pkg_{i}"), 0, 36.0, py, 468.0, 82.0);
        }
        if matches!(st.system, UiSystem::IosStyle) {
            draw_ios_bottom_bar(c, hb, p, 5, st.nav_mode);
        } else {
            draw_m3e_bottom_toolbar(c, hb, p, 5, st.nav_mode);
        }
    }
}

fn render_ios_home(c: &mut Canvas, hb: &mut HitBoxRegistry, p: &Palette, st: &PulihState) {
    // iOS Status Bar + Large Title
    c.draw_text(28.0, 22.0, "9:30", 2.1, p.on_surface, Align::Left);
    let slot_status = if st.switch_slot_b { "SLOT B  94%" } else { "SLOT A  94%" };
    c.draw_text(512.0, 22.0, slot_status, 1.8, p.on_surface_variant, Align::Right);
    c.draw_text(28.0, 74.0, "Pulih Recovery", 3.1, p.on_surface, Align::Left);
    c.draw_text(28.0, 114.0, "YASVARA OS | POCO F7 ONYX", 1.5, p.on_surface_variant, Align::Left);

    // iOS Segmented Pill Bar
    let seg_x = 24.0;
    let seg_y = 148.0;
    let seg_w = 492.0;
    let seg_h = 52.0;
    c.fill_squircle(seg_x, seg_y, seg_w, seg_h, 14.0, p.surface_container_high);
    let labels = ["Reboot", "Fastboot", "Power Off"];
    let cell_w = (seg_w - 8.0) / 3.0;
    for (idx, label) in labels.iter().enumerate() {
        let ix = seg_x + 4.0 + idx as f32 * cell_w;
        if idx == st.pressed_group_idx {
            c.fill_squircle(ix, seg_y + 4.0, cell_w, seg_h - 8.0, 11.0, p.surface_container);
        }
        let fg = if idx == st.pressed_group_idx { p.on_surface } else { p.on_surface_variant };
        c.draw_text(ix + cell_w * 0.5, seg_y + 19.0, label, 1.85, fg, Align::Center);
        hb.register(format!("ios_segmented_{idx}"), 0, ix, seg_y + 4.0, cell_w, seg_h - 8.0);
    }

    // iOS Grouped Inset List
    c.draw_text(38.0, 224.0, "RECOVERY ACTIONS", 1.5, p.on_surface_variant, Align::Left);
    let list_y = 248.0;
    let row_h = 104.0;
    let list_h = row_h * RECOVERY_ITEMS.len() as f32;
    c.fill_squircle(24.0, list_y, 492.0, list_h, 22.0, p.surface_container);

    let badge_colors = [p.primary, p.error, p.ios_green, p.ios_purple, p.ios_orange];
    for (idx, (title, subtitle, icon)) in RECOVERY_ITEMS.iter().enumerate() {
        let ry = list_y + idx as f32 * row_h;
        if idx == st.selected_action {
            c.fill_rect(26.0, ry + 2.0, 488.0, row_h - 4.0, with_alpha(p.primary, 28));
        }
        c.fill_squircle(42.0, ry + 24.0, 56.0, 56.0, 14.0, badge_colors[idx]);
        c.draw_icon(icon, 70.0, ry + 52.0, 28.0, 0xFFFFFFFF);
        c.draw_text(114.0, ry + 28.0, title, 2.25, p.on_surface, Align::Left);
        c.draw_text(114.0, ry + 60.0, subtitle, 1.45, p.on_surface_variant, Align::Left);
        c.draw_icon("chevron_right", 492.0, ry + 52.0, 20.0, p.outline);
        if idx + 1 < RECOVERY_ITEMS.len() {
            c.fill_rect(114.0, ry + row_h - 1.0, 392.0, 1.0, p.outline_variant);
        }
        hb.register(format!("ios_list_row_{idx}"), 0, 24.0, ry + 1.0, 492.0, row_h - 2.0);
    }

    // iOS Grouped Switches Card
    let sw_card_y = 794.0;
    c.draw_text(38.0, sw_card_y - 22.0, "FLASH SAFETY", 1.5, p.on_surface_variant, Align::Left);
    c.fill_squircle(24.0, sw_card_y, 492.0, 168.0, 22.0, p.surface_container);

    c.draw_text(44.0, sw_card_y + 32.0, "Verify AVB Signature", 2.0, p.on_surface, Align::Left);
    c.fill_rrect(418.0, sw_card_y + 20.0, 78.0, 44.0, 22.0, if st.switch_avb { p.ios_green } else { p.surface_container_highest });
    c.fill_circle(if st.switch_avb { 474.0 } else { 440.0 }, sw_card_y + 42.0, 18.0, 0xFFFFFFFF);
    hb.register("ios_switch_green", 0, 418.0, sw_card_y + 20.0, 78.0, 44.0);

    c.fill_rect(44.0, sw_card_y + 84.0, 456.0, 1.0, p.outline_variant);

    c.draw_text(44.0, sw_card_y + 116.0, "Auto-Mount Super", 2.0, p.on_surface, Align::Left);
    c.fill_rrect(418.0, sw_card_y + 104.0, 78.0, 44.0, 22.0, if st.switch_automount { p.primary } else { p.surface_container_highest });
    c.fill_circle(if st.switch_automount { 474.0 } else { 440.0 }, sw_card_y + 126.0, 18.0, 0xFFFFFFFF);
    hb.register("ios_switch_blue", 0, 418.0, sw_card_y + 104.0, 78.0, 44.0);

    draw_ios_bottom_bar(c, hb, p, 0, st.nav_mode);
}

fn render_shell_screen(c: &mut Canvas, hb: &mut HitBoxRegistry, p: &Palette, st: &PulihState) {
    c.draw_text(28.0, 22.0, "09:30", 2.0, p.on_surface, Align::Left);
    c.draw_text(512.0, 22.0, "PULIH-SH | ROOT", 1.8, p.on_surface_variant, Align::Right);

    c.fill_rrect(20.0, 56.0, 500.0, 72.0, 24.0, p.surface_container);
    c.draw_text(42.0, 78.0, "PULIH SHELL & TRACE", 2.4, p.on_surface, Align::Left);

    // Partition & Mount Status Card
    c.fill_rrect(20.0, 146.0, 500.0, 180.0, 22.0, p.surface_container);
    c.draw_text(38.0, 166.0, "MOUNTED PARTITIONS (ONYX)", 1.6, p.on_surface_variant, Align::Left);
    c.draw_text(38.0, 202.0, "/SYSTEM   EROFS   RO  MOUNTED", 1.7, p.on_surface, Align::Left);
    c.draw_text(38.0, 234.0, "/VENDOR   EROFS   RO  MOUNTED", 1.7, p.on_surface, Align::Left);
    c.draw_text(38.0, 266.0, "/DATA     F2FS    RW  DECRYPTED", 1.7, p.primary, Align::Left);
    let super_txt = if st.switch_automount {
        "/SUPER    DYNAMIC RW  AUTO-MOUNT"
    } else {
        "/SUPER    DYNAMIC RO  MANUAL"
    };
    c.draw_text(38.0, 298.0, super_txt, 1.7, p.on_surface_variant, Align::Left);

    // Live Trace Terminal Box
    c.fill_rrect(20.0, 344.0, 500.0, 610.0, 22.0, p.surface_container_low);
    c.stroke_rrect(20.0, 344.0, 500.0, 610.0, 22.0, 1.5, p.outline_variant);
    c.draw_text(38.0, 366.0, "PULIH-SH # TRACE --LIVE", 1.7, p.primary, Align::Left);
    let start = st.trace_log.len().saturating_sub(14);
    for (i, line) in st.trace_log[start..].iter().enumerate() {
        let short: String = line.chars().take(42).collect();
        c.draw_text(38.0, 408.0 + i as f32 * 36.0, &short, 1.35, p.on_surface, Align::Left);
    }

    // Quick shell action buttons
    c.fill_rrect(20.0, 974.0, 240.0, 64.0, 22.0, p.primary_container);
    c.draw_text(140.0, 998.0, "MOUNT /SUPER", 1.9, p.on_primary_container, Align::Center);
    hb.register("shell_mount_super", 0, 20.0, 974.0, 240.0, 64.0);

    c.fill_rrect(280.0, 974.0, 240.0, 64.0, 22.0, p.secondary_container);
    c.draw_text(400.0, 998.0, "CLEAR TRACE", 1.9, p.on_secondary_container, Align::Center);
    hb.register("shell_clear_trace", 0, 280.0, 974.0, 240.0, 64.0);

    if matches!(st.system, UiSystem::IosStyle) {
        draw_ios_bottom_bar(c, hb, p, 3, st.nav_mode);
    } else {
        draw_m3e_bottom_toolbar(c, hb, p, 3, st.nav_mode);
    }
}

fn render_settings_screen(c: &mut Canvas, hb: &mut HitBoxRegistry, p: &Palette, st: &PulihState) {
    c.draw_text(28.0, 22.0, "09:30", 2.0, p.on_surface, Align::Left);
    c.draw_text(512.0, 22.0, "SETTINGS | 120HZ", 1.8, p.on_surface_variant, Align::Right);

    c.fill_rrect(20.0, 56.0, 500.0, 72.0, 24.0, p.surface_container);
    c.draw_text(42.0, 78.0, "PULIH SETTINGS", 2.5, p.on_surface, Align::Left);

    // Preset Toggle Row
    c.fill_rrect(20.0, 148.0, 500.0, 132.0, 24.0, p.surface_container);
    c.draw_text(42.0, 168.0, "DESIGN SYSTEM & THEME", 1.6, p.on_surface_variant, Align::Left);
    let m3e_active = matches!(st.system, UiSystem::M3Expressive);
    c.fill_rrect(40.0, 206.0, 220.0, 54.0, 27.0, if m3e_active { p.primary } else { p.surface_container_high });
    c.draw_text(150.0, 226.0, "M3 EXPRESSIVE", 1.8, if m3e_active { p.on_primary } else { p.on_surface }, Align::Center);
    hb.register("settings_sys_m3e", 0, 40.0, 206.0, 220.0, 54.0);

    c.fill_rrect(280.0, 206.0, 220.0, 54.0, 27.0, if !m3e_active { p.primary } else { p.surface_container_high });
    c.draw_text(390.0, 226.0, "IOS STYLE", 1.8, if !m3e_active { p.on_primary } else { p.on_surface }, Align::Center);
    hb.register("settings_sys_ios", 0, 280.0, 206.0, 220.0, 54.0);

    // Switches
    c.fill_rrect(20.0, 298.0, 500.0, 290.0, 24.0, p.surface_container);
    let rows = [
        ("Verify AVB Signature", st.switch_avb, "switch_avb_on"),
        ("Force Slot B Fallback", st.switch_slot_b, "switch_slot_off"),
        ("Auto-Mount Super", st.switch_automount, "ios_switch_blue"),
        ("Show HitBox Overlay", st.show_hitboxes, "settings_toggle_hb"),
    ];
    for (i, (lbl, on, id)) in rows.iter().enumerate() {
        let ry = 324.0 + i as f32 * 66.0;
        c.draw_text(42.0, ry + 12.0, lbl, 1.9, p.on_surface, Align::Left);
        let track = if *on {
            if matches!(st.system, UiSystem::IosStyle) { p.ios_green } else { p.primary }
        } else {
            p.surface_container_highest
        };
        c.fill_rrect(418.0, ry, 78.0, 42.0, 21.0, track);
        c.fill_circle(if *on { 474.0 } else { 440.0 }, ry + 21.0, 16.0, 0xFFFFFFFF);
        hb.register(*id, 0, 418.0, ry, 78.0, 42.0);
    }

    // Brightness slider
    c.fill_rrect(20.0, 608.0, 500.0, 128.0, 24.0, p.surface_container);
    c.draw_text(42.0, 632.0, "DISPLAY BRIGHTNESS", 1.7, p.on_surface_variant, Align::Left);
    let pct_txt = format!("{}%", (st.slider_val * 100.0).round() as u32);
    c.draw_text(496.0, 632.0, &pct_txt, 1.9, p.primary, Align::Right);
    let sx = 42.0;
    let sw = 456.0;
    let sy = 684.0;
    let handle_x = sx + sw * st.slider_val.clamp(0.05, 0.95);
    c.fill_rrect(sx, sy - 9.0, (handle_x - sx - 8.0).max(16.0), 18.0, 9.0, p.primary);
    c.fill_rrect(handle_x + 8.0, sy - 9.0, (sx + sw - handle_x - 8.0).max(16.0), 18.0, 9.0, p.secondary_container);
    c.fill_rrect(handle_x - 3.5, sy - 24.0, 7.0, 48.0, 3.5, p.primary);
    hb.register("brightness_slider", 0, sx, sy - 24.0, sw, 48.0);

    // System Navigation Mode Card (y = 752..910)
    c.fill_rrect(20.0, 752.0, 500.0, 158.0, 24.0, p.surface_container);
    c.draw_text(42.0, 772.0, "SYSTEM NAVIGATION", 1.6, p.on_surface_variant, Align::Left);
    let gesture_active = st.nav_mode == NavMode::Gesture;
    let btn_r = if matches!(st.system, UiSystem::IosStyle) { 16.0 } else { 26.0 };
    c.fill_rrect(40.0, 804.0, 220.0, 52.0, btn_r, if gesture_active { p.primary } else { p.surface_container_high });
    c.draw_text(150.0, 823.0, "GESTURE NAV", 1.75, if gesture_active { p.on_primary } else { p.on_surface }, Align::Center);
    hb.register("settings_nav_gesture", 0, 40.0, 804.0, 220.0, 52.0);

    c.fill_rrect(280.0, 804.0, 220.0, 52.0, btn_r, if !gesture_active { p.primary } else { p.surface_container_high });
    c.draw_text(390.0, 823.0, "3-BUTTON NAV", 1.75, if !gesture_active { p.on_primary } else { p.on_surface }, Align::Center);
    hb.register("settings_nav_3btn", 0, 280.0, 804.0, 220.0, 52.0);

    let nav_sub = if gesture_active {
        "Edge swipe back + gesture pill"
    } else {
        "Classic Back | Home | Recents bar"
    };
    c.draw_text(42.0, 876.0, nav_sub, 1.38, p.on_surface_variant, Align::Left);

    // Appearance (Dark / Light) Card (y = 926..1040)
    c.fill_rrect(20.0, 926.0, 500.0, 114.0, 24.0, p.surface_container);
    c.draw_text(42.0, 944.0, "APPEARANCE", 1.6, p.on_surface_variant, Align::Left);
    let dark_active = matches!(st.mode, UiMode::Dark);
    let mode_r = if matches!(st.system, UiSystem::IosStyle) { 14.0 } else { 24.0 };
    c.fill_rrect(40.0, 976.0, 220.0, 48.0, mode_r, if dark_active { p.primary } else { p.surface_container_high });
    c.draw_text(150.0, 993.0, "DARK", 1.75, if dark_active { p.on_primary } else { p.on_surface }, Align::Center);
    hb.register("settings_mode_dark", 0, 40.0, 976.0, 220.0, 48.0);

    c.fill_rrect(280.0, 976.0, 220.0, 48.0, mode_r, if !dark_active { p.primary } else { p.surface_container_high });
    c.draw_text(390.0, 993.0, "LIGHT", 1.75, if !dark_active { p.on_primary } else { p.on_surface }, Align::Center);
    hb.register("settings_mode_light", 0, 280.0, 976.0, 220.0, 48.0);

    if matches!(st.system, UiSystem::IosStyle) {
        draw_ios_bottom_bar(c, hb, p, 4, st.nav_mode);
    } else {
        draw_m3e_bottom_toolbar(c, hb, p, 4, st.nav_mode);
    }
}

/// Single Source of Truth Pure-Rust Framebuffer Renderer (100% identical between headless PNG & live localhost preview).
fn render_pulih_frame(st: &PulihState) -> (Canvas, HitBoxRegistry) {
    let p = core_bridge::resolve_palette(st.system, st.mode);
    let mut c = Canvas::new(PHONE_W, PHONE_H, p.surface);
    let mut hb = HitBoxRegistry::default();

    let draw_nav = |c: &mut Canvas, hb: &mut HitBoxRegistry, p: &Palette, sys: UiSystem, scr: usize, nav: NavMode| {
        if matches!(sys, UiSystem::IosStyle) {
            draw_ios_bottom_bar(c, hb, p, scr, nav);
        } else {
            draw_m3e_bottom_toolbar(c, hb, p, scr, nav);
        }
    };

    match st.screen {
        0 => {
            if matches!(st.system, UiSystem::IosStyle) {
                render_ios_home(&mut c, &mut hb, &p, st);
            } else {
                render_m3e_home(&mut c, &mut hb, &p, st);
            }
        }
        1 => {
            ui_files::render_files_screen(&mut c, &mut hb, &p, st.system, &st.fm);
            draw_nav(&mut c, &mut hb, &p, st.system, 1, st.nav_mode);
        }
        2 => {
            ui_browser::render_browser_screen(&mut c, &mut hb, &p, st.system, &st.browser, st.nav_mode);
        }
        3 => render_shell_screen(&mut c, &mut hb, &p, st),
        4 => render_settings_screen(&mut c, &mut hb, &p, st),
        5 => render_m3e_ota_components(&mut c, &mut hb, &p, st),
        6 => {
            ui_recovery_screens::render_wipe_screen(&mut c, &mut hb, &p, st.system, &st.wipe);
            draw_nav(&mut c, &mut hb, &p, st.system, 6, st.nav_mode);
        }
        7 => {
            ui_recovery_screens::render_backup_screen(&mut c, &mut hb, &p, st.system, &st.backup);
            draw_nav(&mut c, &mut hb, &p, st.system, 7, st.nav_mode);
        }
        8 => {
            ui_recovery_screens::render_adb_screen(&mut c, &mut hb, &p, st.system, &st.adb);
            draw_nav(&mut c, &mut hb, &p, st.system, 8, st.nav_mode);
        }
        _ => render_m3e_home(&mut c, &mut hb, &p, st),
    }

    // Layer 1 Recents App Switcher Overlay
    if st.recents_open {
        draw_recents_overlay(&mut c, &mut hb, &p, st);
    }

    // System 3-Button Navigation Bar (y = 1148..1200)
    if st.nav_mode == NavMode::ThreeButton {
        draw_three_button_navbar(&mut c, &mut hb, &p, st);
    }

    // Real-Time Pure-Rust Touch Ripple
    if st.ripple_t < 1.0 {
        let ease = 1.0 - (1.0 - st.ripple_t) * (1.0 - st.ripple_t);
        let rad = 10.0 + ease * 52.0;
        let alpha = ((1.0 - st.ripple_t) * 90.0).clamp(0.0, 90.0) as u8;
        c.fill_circle(st.ripple_x, st.ripple_y, rad * 0.72, with_alpha(p.primary, alpha / 2));
        c.stroke_circle(st.ripple_x, st.ripple_y, rad, 2.5, with_alpha(p.primary, alpha));
    }

    // Predictive Edge-Swipe Back Pill (left or right edge)
    if st.back_edge != 0 && st.back_pull > 6.0 {
        let ready = st.back_pull >= 42.0;
        let pull_frac = (st.back_pull / 72.0).clamp(0.0, 1.0);
        let pill_w = 34.0 + pull_frac * 28.0;
        let pill_h = 68.0;
        let py = (st.back_y - pill_h * 0.5).clamp(96.0, PHONE_H as f32 - 164.0);
        let (pill_bg, pill_fg) = if ready {
            (p.primary, p.on_primary)
        } else {
            (p.surface_container_highest, p.on_surface)
        };
        if st.back_edge < 0 {
            c.fill_rrect_corners(0.0, py, pill_w, pill_h, [0.0, 34.0, 34.0, 0.0], pill_bg);
            c.draw_text(pill_w * 0.52, py + 24.0, "<", 2.4, pill_fg, Align::Center);
        } else {
            let px = PHONE_W as f32 - pill_w;
            c.fill_rrect_corners(px, py, pill_w, pill_h, [34.0, 0.0, 0.0, 34.0], pill_bg);
            c.draw_text(px + pill_w * 0.48, py + 24.0, ">", 2.4, pill_fg, Align::Center);
        }
    }

    // Subtle Screen Transition Flash / Slide Bar
    if st.transition_t < 1.0 {
        let rem = (1.0 - st.transition_t).clamp(0.0, 1.0);
        let veil_a = (rem * 28.0) as u8;
        c.fill_rect(0.0, 0.0, PHONE_W as f32, PHONE_H as f32, with_alpha(p.primary, veil_a));
        let bar_w = (PHONE_W as f32) * (1.0 - rem * 0.65);
        c.fill_rrect(0.0, 0.0, bar_w, 4.0, 2.0, with_alpha(p.primary, (rem * 220.0) as u8));
    }

    // Optional pixel-exact HitBox overlay rendered directly by Rust
    if st.show_hitboxes {
        for b in &hb.boxes {
            let color = if b.layer > 0 { 0xFFFFB74D } else { 0xFF00E5FF };
            c.stroke_rrect(b.x, b.y, b.w, b.h, 8.0, 2.0, color);
        }
    }

    (c, hb)
}

/// Screen 1: `01_pulih_m3e_dark.png` (540x1200, M3 Expressive Dark)
fn render_01_pulih_m3e_dark(_p: &Palette) -> (Canvas, HitBoxRegistry) {
    render_pulih_frame(&PulihState::preset_m3e_dark())
}

/// Screen 2: `02_pulih_m3e_light.png` (540x1200, M3 Expressive Light + Component Showcase + ModalBottomSheet)
fn render_02_pulih_m3e_light(_p: &Palette) -> (Canvas, HitBoxRegistry) {
    render_pulih_frame(&PulihState::preset_m3e_light())
}

/// Screens 3 & 4: `03_pulih_ios_dark.png` and `04_pulih_ios_light.png` (540x1200, `DesignSystem::IosStyle`)
fn render_pulih_ios(p: &Palette) -> (Canvas, HitBoxRegistry) {
    let st = if matches!(p.mode, UiMode::Light) {
        PulihState::preset_ios_light()
    } else {
        PulihState::preset_ios_dark()
    };
    render_pulih_frame(&st)
}

/// Screen 5: `05_shapes_icons_gallery.png` (1080x720, M3E Shapes + Mid-Morph Strip + 48px Material Symbols Icons)
fn render_05_shapes_icons_gallery(p: &Palette) -> Canvas {
    let mut c = Canvas::new(GALLERY_W, GALLERY_H, p.surface);

    c.draw_text(36.0, 24.0, "M3 EXPRESSIVE SHAPES & MATERIAL SYMBOLS GALLERY", 2.6, p.on_surface, Align::Left);
    c.draw_text(1044.0, 30.0, "1080X720 VECTOR AUDIT", 1.7, p.on_surface_variant, Align::Right);

    // Row 1: 6 Core M3E Expressive Shapes
    let shapes = core_bridge::gallery_shapes();
    let colors = [
        p.primary,
        p.secondary,
        p.tertiary,
        p.primary_container,
        p.secondary_container,
        p.tertiary_container,
    ];
    let card_w = 158.0;
    let gap = 12.0;
    for (i, ((name, shape), &col)) in shapes.iter().zip(colors.iter()).enumerate() {
        let x = 36.0 + i as f32 * (card_w + gap);
        let y = 74.0;
        c.fill_rrect(x, y, card_w, 156.0, 22.0, p.surface_container);
        let norm = core_bridge::sample_shape_points(*shape, 72);
        let poly = transform_contour(&norm, x + card_w * 0.5, y + 66.0, 44.0);
        c.fill_polygon(&poly, col);
        c.draw_text(x + card_w * 0.5, y + 128.0, name, 1.7, p.on_surface, Align::Center);
    }

    // Row 2: Mid-Morph Sequence (SoftBurst -> Clover at t = 0.00, 0.25, 0.50, 0.75, 1.00)
    c.fill_rrect(36.0, 248.0, 1008.0, 140.0, 24.0, p.surface_container);
    c.draw_text(58.0, 266.0, "SHAPE MORPH INTERPOLATION (SOFTBURST -> CLOVER)", 1.7, p.on_surface_variant, Align::Left);
    let (from_s, to_s) = core_bridge::morph_endpoints();
    let morph_ts = [0.0f32, 0.25, 0.50, 0.75, 1.00];
    for (i, &t) in morph_ts.iter().enumerate() {
        let cx = 140.0 + i as f32 * 200.0;
        let cy = 330.0;
        let norm = core_bridge::sample_morph_points(from_s, to_s, t, 72);
        let poly = transform_contour(&norm, cx, cy, 34.0);
        c.fill_polygon(&poly, p.primary);
        c.draw_text(cx, 370.0, &format!("T={t:.2}"), 1.5, p.on_surface, Align::Center);
    }

    // Row 3: 48px Material Symbols Vector Icons Grid (2 rows x 8 cols = 16 icons)
    c.fill_rrect(36.0, 406.0, 1008.0, 286.0, 24.0, p.surface_container);
    c.draw_text(58.0, 424.0, "MATERIAL SYMBOLS VECTOR ICONS (CRISP 48PX)", 1.7, p.on_surface_variant, Align::Left);
    let icon_names = [
        "install", "wipe", "backup", "terminal", "adb", "reboot", "power", "home",
        "folder", "settings", "check", "chevron_right", "chevron_down", "lock", "wifi", "warning",
    ];
    for (idx, name) in icon_names.iter().enumerate() {
        let col = idx % 8;
        let row = idx / 8;
        let ix = 64.0 + col as f32 * 122.0;
        let iy = 460.0 + row as f32 * 110.0;
        c.fill_rrect(ix, iy, 104.0, 94.0, 18.0, p.surface_container_high);
        c.draw_icon(name, ix + 52.0, iy + 38.0, 48.0, p.primary);
        let short = match *name { "chevron_right" => "CHEV >", "chevron_down" => "CHEV V", other => if other.len() > 8 { &other[..8] } else { other } };
        c.draw_text(ix + 52.0, iy + 74.0, short, 1.35, p.on_surface_variant, Align::Center);
    }

    c
}

/// Screen 6: `06_spring_motion_audit.png` (1080x720, Expressive vs Standard vs iOS + 80ms Reversal)
fn render_06_spring_motion_audit(p: &Palette, results: &[SpringAuditResult]) -> Canvas {
    let mut c = Canvas::new(GALLERY_W, GALLERY_H, p.surface);

    c.draw_text(36.0, 24.0, "SPRING MOTION: M3E EXPRESSIVE VS STANDARD VS IOS", 2.0, p.on_surface, Align::Left);
    c.draw_text(1044.0, 28.0, "0..600MS + 80MS REVERSAL", 1.7, p.on_surface_variant, Align::Right);

    let curve_colors = [
        0xFF7C4DFF, // Expressive Spatial (vibrant violet)
        0xFFB388FF, // Expressive Effects (soft violet)
        0xFF00BFA5, // Standard Spatial (teal)
        0xFF64FFDA, // Standard Effects (mint)
        0xFF0A84FF, // iOS Spatial (Apple blue)
        0xFFFF9F0A, // iOS Effects (Apple amber)
    ];

    // Legend strip
    for (i, res) in results.iter().enumerate() {
        let lx = 36.0 + (i % 3) as f32 * 344.0;
        let ly = 64.0 + (i / 3) as f32 * 26.0;
        let col = curve_colors[i % curve_colors.len()];
        c.fill_rrect(lx, ly, 22.0, 12.0, 4.0, col);
        let tag = format!(
            "{} (OV {:.1}%, {:.0}MS)",
            res.name, res.overshoot_pct, res.settle_ms
        );
        c.draw_text(lx + 30.0, ly + 1.0, &tag, 1.45, p.on_surface, Align::Left);
    }

    // Panel 1: Step Response (0..600ms)
    draw_spring_panel(
        &mut c,
        p,
        36.0,
        126.0,
        1008.0,
        270.0,
        "STEP RESPONSE (0.0 -> 1.0, 0..600MS)",
        results,
        &curve_colors,
        false,
    );

    // Panel 2: 80ms Mid-Flight Reversal (0.0 -> 1.0 -> 0.0 at t=80ms)
    draw_spring_panel(
        &mut c,
        p,
        36.0,
        418.0,
        1008.0,
        270.0,
        "80MS MID-FLIGHT REVERSAL (VELOCITY-PRESERVING)",
        results,
        &curve_colors,
        true,
    );

    c
}

#[allow(clippy::too_many_arguments)]
fn draw_spring_panel(
    c: &mut Canvas,
    p: &Palette,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    title: &str,
    results: &[SpringAuditResult],
    colors: &[u32],
    is_reversal: bool,
) {
    c.fill_rrect(x, y, w, h, 22.0, p.surface_container);
    c.draw_text(x + 22.0, y + 16.0, title, 1.75, p.on_surface, Align::Left);

    let px = x + 64.0;
    let py = y + 48.0;
    let pw = w - 92.0;
    let ph = h - 84.0;
    let y_min = -0.15f32;
    let y_max = 1.30f32;

    let map_x = |ms: f32| px + (ms / 600.0) * pw;
    let map_y = |val: f32| py + ph - ((val - y_min) / (y_max - y_min)) * ph;

    // Grid lines
    for &yv in &[0.0f32, 0.5, 1.0, 1.25] {
        let gy = map_y(yv);
        if (yv - 1.0).abs() < 0.01 {
            c.draw_dashed_hline(px, px + pw, gy, 8.0, 6.0, 1.8, p.outline);
        } else {
            c.draw_line(px, gy, px + pw, gy, 1.0, p.outline_variant);
        }
        c.draw_text(px - 10.0, gy - 5.0, &format!("{yv:.2}"), 1.35, p.on_surface_variant, Align::Right);
    }

    for ms in (0..=600).step_by(100) {
        let gx = map_x(ms as f32);
        c.draw_line(gx, py, gx, py + ph, 1.0, p.outline_variant);
        c.draw_text(gx, py + ph + 10.0, &format!("{ms}MS"), 1.35, p.on_surface_variant, Align::Center);
    }

    // Highlight 80ms reversal line
    if is_reversal {
        let rx = map_x(80.0);
        c.draw_line(rx, py, rx, py + ph, 2.2, p.error);
        c.draw_text(rx + 8.0, py + 6.0, "T=80MS REVERSE", 1.4, p.error, Align::Left);
    }

    // Plot curves
    for (idx, res) in results.iter().enumerate() {
        let samples = if is_reversal {
            &res.reversal_samples
        } else {
            &res.step_samples
        };
        let pts: Vec<(f32, f32)> = samples
            .iter()
            .step_by(3)
            .map(|&(ms, val)| (map_x(ms), map_y(val)))
            .collect();
        let thickness = if res.kind == "spatial" { 3.0 } else { 1.8 };
        c.draw_polyline(&pts, thickness, colors[idx % colors.len()]);
    }
}

// ============================================================================
// 7. Automated Numerical Audits & Structured JSON/Text Output
// ============================================================================

#[derive(Clone, Debug)]
struct ThemeContrastAudit {
    theme_name: &'static str,
    on_surface_vs_surface: f32,
    on_primary_vs_primary: f32,
    on_primary_container_vs_container: f32,
    on_secondary_container_vs_container: f32,
    on_error_vs_error: f32,
    min_ratio: f32,
    wcag_aa_pass: bool,
}

#[derive(Clone, Debug)]
struct ScreenHitboxAudit {
    screen_file: &'static str,
    hitbox_count: usize,
    overlap_count: usize,
    overlaps: Vec<(String, String)>,
}

struct AuditBundle {
    manifest: ManifestSummary,
    contrasts: Vec<ThemeContrastAudit>,
    hitboxes: Vec<ScreenHitboxAudit>,
    springs: Vec<SpringAuditResult>,
    png_files: Vec<(&'static str, Vec<u8>)>,
}

fn audit_theme_contrast(p: &Palette) -> ThemeContrastAudit {
    let r1 = core_bridge::wcag_contrast(p.on_surface, p.surface);
    let r2 = core_bridge::wcag_contrast(p.on_primary, p.primary);
    let r3 = core_bridge::wcag_contrast(p.on_primary_container, p.primary_container);
    let r4 = core_bridge::wcag_contrast(p.on_secondary_container, p.secondary_container);
    let r5 = core_bridge::wcag_contrast(p.on_error, p.error);
    let min_ratio = r1.min(r2).min(r3).min(r4).min(r5);
    ThemeContrastAudit {
        theme_name: p.label,
        on_surface_vs_surface: r1,
        on_primary_vs_primary: r2,
        on_primary_container_vs_container: r3,
        on_secondary_container_vs_container: r4,
        on_error_vs_error: r5,
        min_ratio,
        wcag_aa_pass: min_ratio >= 4.5,
    }
}

fn run_full_audit() -> AuditBundle {
    let manifest = core_bridge::manifest_summary();

    let p_m3e_dark = core_bridge::resolve_palette(UiSystem::M3Expressive, UiMode::Dark);
    let p_m3e_light = core_bridge::resolve_palette(UiSystem::M3Expressive, UiMode::Light);
    let p_ios_dark = core_bridge::resolve_palette(UiSystem::IosStyle, UiMode::Dark);
    let p_ios_light = core_bridge::resolve_palette(UiSystem::IosStyle, UiMode::Light);

    let contrasts = vec![
        audit_theme_contrast(&p_m3e_dark),
        audit_theme_contrast(&p_m3e_light),
        audit_theme_contrast(&p_ios_dark),
        audit_theme_contrast(&p_ios_light),
    ];

    let springs: Vec<SpringAuditResult> = core_bridge::spring_catalog()
        .into_iter()
        .map(simulate_spring)
        .collect();

    let (c1, hb1) = render_01_pulih_m3e_dark(&p_m3e_dark);
    let (c2, hb2) = render_02_pulih_m3e_light(&p_m3e_light);
    let (c3, hb3) = render_pulih_ios(&p_ios_dark);
    let (c4, hb4) = render_pulih_ios(&p_ios_light);
    let c5 = render_05_shapes_icons_gallery(&p_m3e_dark);
    let c6 = render_06_spring_motion_audit(&p_m3e_dark, &springs);

    let make_hb = |file: &'static str, reg: HitBoxRegistry| {
        let overlaps = reg.find_overlaps();
        ScreenHitboxAudit {
            screen_file: file,
            hitbox_count: reg.boxes.len(),
            overlap_count: overlaps.len(),
            overlaps,
        }
    };

    let hitboxes = vec![
        make_hb("01_pulih_m3e_dark.png", hb1),
        make_hb("02_pulih_m3e_light.png", hb2),
        make_hb("03_pulih_ios_dark.png", hb3),
        make_hb("04_pulih_ios_light.png", hb4),
    ];

    let png_files = vec![
        ("01_pulih_m3e_dark.png", png::encode_rgba(c1.w, c1.h, &c1.rgba)),
        ("02_pulih_m3e_light.png", png::encode_rgba(c2.w, c2.h, &c2.rgba)),
        ("03_pulih_ios_dark.png", png::encode_rgba(c3.w, c3.h, &c3.rgba)),
        ("04_pulih_ios_light.png", png::encode_rgba(c4.w, c4.h, &c4.rgba)),
        ("05_shapes_icons_gallery.png", png::encode_rgba(c5.w, c5.h, &c5.rgba)),
        ("06_spring_motion_audit.png", png::encode_rgba(c6.w, c6.h, &c6.rgba)),
    ];

    AuditBundle {
        manifest,
        contrasts,
        hitboxes,
        springs,
        png_files,
    }
}

fn format_audit_json(b: &AuditBundle) -> String {
    let mut s = String::with_capacity(4096);
    s.push_str("{\n");
    s.push_str(&format!(
        "  \"manifest\": {{\"upstream_version\": \"{}\", \"token_count\": {}, \"shape_count\": {}, \"icon_count\": {}, \"components\": {}}},\n",
        b.manifest.upstream_version,
        b.manifest.token_count,
        b.manifest.shape_count,
        b.manifest.icon_count,
        b.manifest.component_catalog_count
    ));

    s.push_str("  \"wcag_contrast\": [\n");
    for (i, c) in b.contrasts.iter().enumerate() {
        let comma = if i + 1 < b.contrasts.len() { "," } else { "" };
        s.push_str(&format!(
            "    {{\"theme\": \"{}\", \"on_surface\": {:.2}, \"on_primary\": {:.2}, \"on_primary_container\": {:.2}, \"on_secondary_container\": {:.2}, \"on_error\": {:.2}, \"min_ratio\": {:.2}, \"aa_pass\": {}}}{}\n",
            c.theme_name,
            c.on_surface_vs_surface,
            c.on_primary_vs_primary,
            c.on_primary_container_vs_container,
            c.on_secondary_container_vs_container,
            c.on_error_vs_error,
            c.min_ratio,
            c.wcag_aa_pass,
            comma
        ));
    }
    s.push_str("  ],\n");

    s.push_str("  \"hitbox_zero_overlap\": [\n");
    for (i, h) in b.hitboxes.iter().enumerate() {
        let comma = if i + 1 < b.hitboxes.len() { "," } else { "" };
        s.push_str(&format!(
            "    {{\"screen\": \"{}\", \"hitboxes\": {}, \"overlaps\": {}, \"pass\": {}}}{}\n",
            h.screen_file,
            h.hitbox_count,
            h.overlap_count,
            h.overlap_count == 0,
            comma
        ));
    }
    s.push_str("  ],\n");

    s.push_str("  \"spring_motion\": [\n");
    for (i, sp) in b.springs.iter().enumerate() {
        let comma = if i + 1 < b.springs.len() { "," } else { "" };
        s.push_str(&format!(
            "    {{\"name\": \"{}\", \"scheme\": \"{}\", \"kind\": \"{}\", \"stiffness\": {:.1}, \"damping_ratio\": {:.3}, \"settle_ms\": {:.1}, \"peak_value\": {:.4}, \"overshoot_pct\": {:.2}, \"reversal_80ms_peak\": {:.4}, \"reversal_80ms_settle_ms\": {:.1}}}{}\n",
            sp.name,
            sp.scheme,
            sp.kind,
            sp.stiffness,
            sp.damping_ratio,
            sp.settle_ms,
            sp.peak_value,
            sp.overshoot_pct,
            sp.reversal_peak,
            sp.reversal_settle_ms,
            comma
        ));
    }
    s.push_str("  ]\n");
    s.push_str("}\n");
    s
}

fn print_audit_text(b: &AuditBundle, out_dir: &Path) {
    println!("=== Yasvara M3E Visual Audit Report ===");
    println!(
        "Manifest  : upstream={} | tokens={} | shapes={} | icons={}",
        b.manifest.upstream_version,
        b.manifest.token_count,
        b.manifest.shape_count,
        b.manifest.icon_count
    );
    println!("Output Dir: {}", out_dir.display());
    for (name, bytes) in &b.png_files {
        println!("  [PNG] {} ({} bytes)", name, bytes.len());
    }
    println!("\nWCAG 2.1 Contrast Ratios:");
    for c in &b.contrasts {
        println!(
            "  {:<10} | surf={:5.2}:1 | pri={:5.2}:1 | priC={:5.2}:1 | secC={:5.2}:1 | err={:5.2}:1 | min={:5.2}:1 [{}]",
            c.theme_name,
            c.on_surface_vs_surface,
            c.on_primary_vs_primary,
            c.on_primary_container_vs_container,
            c.on_secondary_container_vs_container,
            c.on_error_vs_error,
            c.min_ratio,
            if c.wcag_aa_pass { "PASS AA" } else { "WARN" }
        );
    }
    println!("\nZero-Overlap HitBox Audit:");
    for h in &b.hitboxes {
        println!(
            "  {:<26} | boxes={:2} | overlaps={} [{}]",
            h.screen_file,
            h.hitbox_count,
            h.overlap_count,
            if h.overlap_count == 0 { "PASS" } else { "FAIL" }
        );
    }
    println!("\nSpring Motion & 80ms Reversal Audit:");
    for sp in &b.springs {
        println!(
            "  {:<18} | k={:6.1} zeta={:.2} | settle={:5.1}ms | peak={:.4} (+{:4.1}%) | rev80_peak={:.3} rev80_settle={:5.1}ms",
            sp.name,
            sp.stiffness,
            sp.damping_ratio,
            sp.settle_ms,
            sp.peak_value,
            sp.overshoot_pct,
            sp.reversal_peak,
            sp.reversal_settle_ms
        );
    }
}

fn run_headless_audit(out_dir: &Path, json_only: bool) -> Result<(), String> {
    fs::create_dir_all(out_dir).map_err(|e| format!("failed to create {}: {e}", out_dir.display()))?;
    let bundle = run_full_audit();

    for (name, bytes) in &bundle.png_files {
        let p = out_dir.join(name);
        fs::write(&p, bytes).map_err(|e| format!("failed to write {}: {e}", p.display()))?;
    }

    let json = format_audit_json(&bundle);
    let report_path = out_dir.join("audit_report.json");
    fs::write(&report_path, &json)
        .map_err(|e| format!("failed to write {}: {e}", report_path.display()))?;

    if json_only {
        print!("{json}");
    } else {
        print_audit_text(&bundle, out_dir);
        println!("\n--- Structured JSON ---\n{json}");
    }
    Ok(())
}

// ============================================================================
// 8. Pure-Rust Interactive Browser Live Debugger (`--serve 127.0.0.1:8788`)
// ============================================================================

mod server {
    use super::*;
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::time::Instant;

    pub fn serve(addr: &str) -> Result<(), String> {
        let bundle = Arc::new(run_full_audit());
        let audit_json = Arc::new(format_audit_json(&bundle));
        let state = Arc::new(Mutex::new(PulihState::preset_m3e_dark()));

        let listener =
            TcpListener::bind(addr).map_err(|e| format!("failed to bind {addr}: {e}"))?;
        println!("Yasvara M3E Pure-Rust Framebuffer Debugger listening at http://{addr}/");
        println!("Endpoints: /  |  /api/frame.rgba  |  /api/touch  |  /api/state  |  /api/audit.json  |  /preview/*.png");

        for stream in listener.incoming() {
            match stream {
                Ok(stream) => {
                    let b = Arc::clone(&bundle);
                    let aj = Arc::clone(&audit_json);
                    let st = Arc::clone(&state);
                    thread::spawn(move || {
                        let _ = handle_client(stream, &b, &aj, &st);
                    });
                }
                Err(e) => eprintln!("accept error: {e}"),
            }
        }
        Ok(())
    }

    fn handle_client(
        mut stream: TcpStream,
        bundle: &AuditBundle,
        audit_json: &str,
        state: &Mutex<PulihState>,
    ) -> std::io::Result<()> {
        let mut buf = [0u8; 8192];
        let n = stream.read(&mut buf)?;
        if n == 0 {
            return Ok(());
        }
        let req = String::from_utf8_lossy(&buf[..n]);
        let first_line = req.lines().next().unwrap_or("");
        let mut parts = first_line.split_whitespace();
        let method = parts.next().unwrap_or("GET");
        let raw_path = parts.next().unwrap_or("/");
        let path = raw_path.split('?').next().unwrap_or(raw_path);

        if method == "GET" && (path == "/" || path == "/index.html") {
            send_response(&mut stream, "200 OK", "text/html; charset=utf-8", DEBUGGER_HTML.as_bytes())
        } else if method == "GET" && path == "/api/frame.rgba" {
            if raw_path.contains("tick=1") {
                let now_ms = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_millis() as u64)
                    .unwrap_or(0);
                if let Ok(mut st) = state.lock() {
                    let dt = if st.last_tick_ms == 0 {
                        0.016f32
                    } else {
                        ((now_ms.saturating_sub(st.last_tick_ms)) as f32 / 1000.0).clamp(0.008, 0.05)
                    };
                    st.last_tick_ms = now_ms;
                    st.anim_time += dt;
                    st.ripple_t = (st.ripple_t + dt * 3.8).min(1.0);
                    st.transition_t = (st.transition_t + dt * 4.5).min(1.0);
                    st.morph_t = (st.anim_time * 0.22) % 1.0;
                }
            }
            let t0 = Instant::now();
            let snapshot = state.lock().unwrap().clone();
            let (canvas, _hb) = render_pulih_frame(&snapshot);
            let elapsed_us = t0.elapsed().as_micros() as u64;
            if let Ok(mut st) = state.lock() {
                st.last_render_us = elapsed_us;
            }
            send_response_extra(
                &mut stream,
                "200 OK",
                "application/octet-stream",
                &format!("X-Render-Us: {elapsed_us}\r\nX-Width: {PHONE_W}\r\nX-Height: {PHONE_H}\r\n"),
                &canvas.rgba,
            )
        } else if method == "GET" && path == "/api/audit.json" {
            send_response(&mut stream, "200 OK", "application/json", audit_json.as_bytes())
        } else if method == "GET" && path == "/api/state" {
            let body = serialize_state(state);
            send_response(&mut stream, "200 OK", "application/json", body.as_bytes())
        } else if method == "POST" && path == "/api/touch" {
            let body_str = req.split("\r\n\r\n").nth(1).unwrap_or("");
            apply_touch(state, body_str);
            let body = serialize_state(state);
            send_response(&mut stream, "200 OK", "application/json", body.as_bytes())
        } else if method == "POST" && path.starts_with("/api/event") {
            let body_str = req.split("\r\n\r\n").nth(1).unwrap_or("");
            apply_event(state, body_str);
            let body = serialize_state(state);
            send_response(&mut stream, "200 OK", "application/json", body.as_bytes())
        } else if method == "GET" && path.starts_with("/preview/") {
            let file = &path["/preview/".len()..];
            if let Some((_, bytes)) = bundle.png_files.iter().find(|(name, _)| *name == file) {
                send_response(&mut stream, "200 OK", "image/png", bytes)
            } else {
                send_response(&mut stream, "404 Not Found", "text/plain", b"Preview PNG not found")
            }
        } else {
            send_response(&mut stream, "404 Not Found", "text/plain", b"Not Found")
        }
    }

    fn execute_smart_back(st: &mut PulihState) {
        if st.recents_open {
            st.recents_open = false;
            st.last_action = "Back: Closed Recents".to_string();
        } else if st.sheet_open {
            st.sheet_open = false;
            st.last_action = "Back: Closed OTA Sheet".to_string();
        } else if st.screen == 2 && st.browser.url_picker_open {
            st.browser.url_picker_open = false;
            st.last_action = "Back: Closed URL Picker".to_string();
        } else if st.screen == 1 && !matches!(st.fm.overlay, pulih_files::FmOverlay::None) {
            st.fm.close_overlay();
            st.last_action = "Back: Closed File Sheet".to_string();
        } else if st.screen == 2 && st.browser.active().hist_idx > 0 {
            st.browser.go_back();
            st.last_action = st.browser.status_msg.clone();
        } else if st.screen == 1 && st.fm.active_pane().virt_path != "/" {
            let p = st.fm.active_pane;
            st.fm.navigate_up(p);
            st.last_action = st.fm.status_msg.clone();
        } else if st.screen != 0 {
            st.screen = 0;
            st.transition_t = 0.0;
            st.last_action = "Back -> Home".to_string();
        } else {
            st.last_action = "Back (Home)".to_string();
        }
        st.push_trace("[gesture] Predictive Back");
    }

    fn apply_touch(state: &Mutex<PulihState>, body: &str) {
        let mut x: f32 = -1.0;
        let mut y: f32 = -1.0;
        let mut kind = "down";
        for pair in body.split('&') {
            let mut kv = pair.splitn(2, '=');
            let k = kv.next().unwrap_or("").trim();
            let v = kv.next().unwrap_or("").trim();
            match k {
                "x" => { if let Ok(val) = v.parse::<f32>() { x = val; } }
                "y" => { if let Ok(val) = v.parse::<f32>() { y = val; } }
                "type" => { kind = v; }
                _ => {}
            }
        }
        let Ok(mut st) = state.lock() else { return; };

        match kind {
            "down" => {
                st.ripple_x = x;
                st.ripple_y = y;
                st.ripple_t = 0.0;
                if st.nav_mode == NavMode::Gesture && x >= 0.0 && x <= 34.0 {
                    st.back_edge = -1;
                    st.back_pull = 0.0;
                    st.back_y = y;
                    return;
                } else if st.nav_mode == NavMode::Gesture && x >= 506.0 && x <= PHONE_W as f32 {
                    st.back_edge = 1;
                    st.back_pull = 0.0;
                    st.back_y = y;
                    return;
                } else {
                    st.back_edge = 0;
                    st.back_pull = 0.0;
                }
            }
            "move" => {
                if st.back_edge == -1 {
                    st.back_pull = (x - 10.0).clamp(0.0, 120.0);
                    st.back_y = y;
                    return;
                } else if st.back_edge == 1 {
                    st.back_pull = (530.0 - x).clamp(0.0, 120.0);
                    st.back_y = y;
                    return;
                }
            }
            "up" => {
                if st.back_edge != 0 {
                    let pull = st.back_pull;
                    st.back_edge = 0;
                    st.back_pull = 0.0;
                    if pull >= 42.0 {
                        execute_smart_back(&mut st);
                        return;
                    } else if pull >= 14.0 {
                        return;
                    }
                    // Short tap near edge (< 14px drag): fall through to normal tap!
                } else {
                    return;
                }
            }
            _ => {}
        }

        let (_c, hb) = render_pulih_frame(&st);
        let hit_id = hb.hit_test(x, y).map(|b| b.id.clone());

        if let Some(id) = hit_id {
            // Allow smooth slider dragging on move
            if kind == "move" && id != "brightness_slider" {
                return;
            }
            st.last_hit_id = id.clone();
            match id.as_str() {
                "top_app_bar_mode_badge" => {
                    st.system = match st.system {
                        UiSystem::M3Expressive => UiSystem::IosStyle,
                        UiSystem::IosStyle => UiSystem::M3Expressive,
                    };
                    st.last_action = format!("Switched -> {}", st.system.as_str());
                }
                "light_header_badge" => {
                    st.mode = match st.mode {
                        UiMode::Dark => UiMode::Light,
                        UiMode::Light => UiMode::Dark,
                    };
                    st.last_action = format!("Mode -> {}", st.mode.as_str());
                }
                "button_group_0" | "ios_segmented_0" => {
                    st.pressed_group_idx = 0;
                    st.last_action = "Power: Reboot".to_string();
                }
                "button_group_1" | "ios_segmented_1" => {
                    st.pressed_group_idx = 1;
                    st.last_action = "Power: Fastboot".to_string();
                }
                "button_group_2" | "ios_segmented_2" => {
                    st.pressed_group_idx = 2;
                    st.last_action = "Power: Power Off".to_string();
                }
                "segmented_item_0" | "ios_list_row_0" => {
                    st.selected_action = 0;
                    st.screen = 5;
                    st.last_action = "Open Install OTA".to_string();
                }
                "segmented_item_1" | "ios_list_row_1" => {
                    st.selected_action = 1;
                    st.screen = 6;
                    st.last_action = "Open Wipe & Format".to_string();
                }
                "segmented_item_2" | "ios_list_row_2" => {
                    st.selected_action = 2;
                    st.screen = 7;
                    st.last_action = "Open Padat ZSTD Backup".to_string();
                }
                "segmented_item_3" | "ios_list_row_3" => {
                    st.selected_action = 3;
                    st.screen = 3;
                    st.last_action = "Open Pulih Shell".to_string();
                }
                "segmented_item_4" | "ios_list_row_4" => {
                    st.selected_action = 4;
                    st.screen = 8;
                    st.last_action = "Open ADB Sideload".to_string();
                }
                "loading_indicator_card" => {
                    st.morph_t = (st.morph_t + 0.15) % 1.0;
                    st.wavy_progress = if st.wavy_progress >= 0.95 { 0.25 } else { (st.wavy_progress + 0.12).min(1.0) };
                    st.last_action = format!("Morph T={:.2} / OTA {}%", st.morph_t, (st.wavy_progress * 100.0) as u32);
                }
                "toolbar_btn_0" | "ios_tab_0" | "wipe_back" | "bk_back" | "adb_back" | "sys_gesture_home" => {
                    st.screen = 0;
                    st.transition_t = 0.0;
                    st.last_action = "Home".to_string();
                }
                "toolbar_btn_1" | "ios_tab_1" => { st.screen = 1; st.transition_t = 0.0; st.last_action = "Tab: Files".to_string(); }
                "toolbar_btn_2" | "ios_tab_2" => { st.screen = 2; st.transition_t = 0.0; st.last_action = "Tab: Chrome Browser".to_string(); }
                "toolbar_btn_3" | "ios_tab_3" => { st.screen = 4; st.transition_t = 0.0; st.last_action = "Tab: Settings".to_string(); }
                "toolbar_fab" | "split_button_leading" | "split_button_trailing" | "ota_pkg_0" | "ota_pkg_1" | "ota_pkg_2" => {
                    st.screen = 5;
                    st.sheet_open = true;
                    st.transition_t = 0.0;
                    st.last_action = "Open OTA Confirm Sheet".to_string();
                }
                "sheet_cancel" => {
                    st.sheet_open = false;
                    st.last_action = "OTA Flash Cancelled".to_string();
                }
                "sheet_confirm" => {
                    st.sheet_open = false;
                    st.wavy_progress = 1.0;
                    st.last_action = "Flashing YASVARA-16.0 -> Slot B".to_string();
                }
                "switch_avb_on" | "ios_switch_green" => {
                    st.switch_avb = !st.switch_avb;
                    st.last_action = format!("Verify AVB: {}", if st.switch_avb { "ON" } else { "OFF" });
                }
                "switch_slot_off" => {
                    st.switch_slot_b = !st.switch_slot_b;
                    st.last_action = format!("Force Slot B: {}", if st.switch_slot_b { "ON" } else { "OFF" });
                }
                "ios_switch_blue" | "shell_mount_super" => {
                    st.switch_automount = !st.switch_automount;
                    st.last_action = format!("Auto-Mount Super: {}", if st.switch_automount { "ON" } else { "OFF" });
                }
                "settings_sys_m3e" => { st.system = UiSystem::M3Expressive; st.last_action = "System: M3 Expressive".to_string(); }
                "settings_sys_ios" => { st.system = UiSystem::IosStyle; st.last_action = "System: iOS Style".to_string(); }
                "settings_nav_gesture" => {
                    st.nav_mode = NavMode::Gesture;
                    st.recents_open = false;
                    st.last_action = "Nav: Gesture Navigation".to_string();
                }
                "settings_nav_3btn" => {
                    st.nav_mode = NavMode::ThreeButton;
                    st.last_action = "Nav: 3-Button Navigation".to_string();
                }
                "settings_mode_dark" => {
                    st.mode = UiMode::Dark;
                    st.last_action = "Mode: Dark".to_string();
                }
                "settings_mode_light" => {
                    st.mode = UiMode::Light;
                    st.last_action = "Mode: Light".to_string();
                }
                "nav3_back" => {
                    execute_smart_back(&mut st);
                }
                "nav3_home" => {
                    st.recents_open = false;
                    st.screen = 0;
                    st.transition_t = 0.0;
                    st.last_action = "Nav: Home".to_string();
                }
                "nav3_recents" => {
                    st.recents_open = !st.recents_open;
                    st.last_action = "Nav: Recents Switcher".to_string();
                }
                "recents_close" => {
                    st.recents_open = false;
                    st.last_action = "Closed Recents".to_string();
                }
                "settings_toggle_hb" => {
                    st.show_hitboxes = !st.show_hitboxes;
                    st.last_action = format!("Hitboxes: {}", if st.show_hitboxes { "ON" } else { "OFF" });
                }
                "shell_clear_trace" => {
                    st.trace_log.clear();
                    st.last_action = "Trace cleared".to_string();
                }
                "brightness_slider" => {
                    let norm = ((x - 42.0) / 456.0).clamp(0.0, 1.0);
                    st.slider_val = norm;
                    st.last_action = format!("Brightness {}%", (norm * 100.0).round() as u32);
                }
                other => {
                    if let Some(rest) = other.strip_prefix("recents_scr_") {
                        if let Ok(idx) = rest.parse::<usize>() {
                            st.screen = idx.min(8);
                            st.recents_open = false;
                            st.transition_t = 0.0;
                            st.last_action = format!("Recents -> {}", st.screen_name());
                        }
                    } else if let Some(msg) = ui_files::handle_files_touch(&mut st.fm, other) {
                        if let Some(zip) = msg.strip_prefix("FLASH_ZIP:") {
                            st.screen = 5;
                            st.sheet_open = true;
                            st.last_action = format!("OTA Ready: {zip}");
                        } else {
                            st.last_action = msg;
                        }
                    } else if let Some(msg) = ui_browser::handle_browser_touch(&mut st.browser, other) {
                        st.last_action = msg;
                    } else if let Some(msg) = ui_recovery_screens::handle_wipe_touch(&mut st.wipe, other) {
                        st.last_action = msg;
                    } else if let Some(msg) = ui_recovery_screens::handle_backup_touch(&mut st.backup, other) {
                        st.last_action = msg;
                    } else if let Some(msg) = ui_recovery_screens::handle_adb_touch(&mut st.adb, other) {
                        st.last_action = msg;
                    } else {
                        st.last_action = format!("Hit: {other}");
                    }
                }
            }
            let act = st.last_action.clone();
            if kind != "move" {
                st.push_trace(format!("[{kind}] ({:.0},{:.0}) -> {id} | {act}", x, y));
            }
        } else if kind == "down" {
            st.last_hit_id = "miss".to_string();
            st.push_trace(format!("[down] ({:.0},{:.0}) -> miss (empty area)", x, y));
        }
    }

    fn apply_event(state: &Mutex<PulihState>, body: &str) {
        if let Ok(mut st) = state.lock() {
            for pair in body.split('&') {
                let mut kv = pair.splitn(2, '=');
                let k = kv.next().unwrap_or("").trim();
                let v = kv.next().unwrap_or("").trim();
                match k {
                    "system" => {
                        st.system = if v == "ios" { UiSystem::IosStyle } else { UiSystem::M3Expressive };
                        st.last_action = format!("Preset: {}", st.system.as_str());
                    }
                    "mode" => {
                        st.mode = if v == "light" { UiMode::Light } else { UiMode::Dark };
                        st.last_action = format!("Mode: {}", st.mode.as_str());
                    }
                    "nav" => {
                        st.nav_mode = if v == "3btn" || v == "three_button" {
                            NavMode::ThreeButton
                        } else {
                            st.recents_open = false;
                            NavMode::Gesture
                        };
                        st.last_action = format!("Nav: {}", st.nav_mode.as_str());
                    }
                    "screen" => {
                        if let Ok(idx) = v.parse::<usize>() {
                            st.screen = idx.min(8);
                            st.transition_t = 0.0;
                            st.last_action = format!("Screen: {}", st.screen_name());
                        }
                    }
                    "gesture" => {
                        if v == "back" {
                            execute_smart_back(&mut st);
                        }
                    }
                    "url" => {
                        let decoded = url_decode(v);
                        if !decoded.is_empty() {
                            st.screen = 2;
                            st.browser.navigate(&decoded);
                            st.last_action = format!("Browser -> {}", decoded);
                        }
                    }
                    "hitboxes" => {
                        st.show_hitboxes = v == "1" || v == "true";
                        st.last_action = format!("Hitboxes: {}", if st.show_hitboxes { "ON" } else { "OFF" });
                    }
                    "sheet" => {
                        st.sheet_open = v == "1" || v == "true";
                        if st.sheet_open { st.screen = 5; }
                        st.last_action = format!("OTA Sheet: {}", if st.sheet_open { "OPEN" } else { "CLOSED" });
                    }
                    "reset" => {
                        *st = PulihState::preset_m3e_dark();
                    }
                    _ => {}
                }
            }
            let act = st.last_action.clone();
            st.push_trace(format!("[ctrl] {act}"));
        }
    }

    fn url_decode(s: &str) -> String {
        let mut out = Vec::with_capacity(s.len());
        let b = s.as_bytes();
        let mut i = 0;
        while i < b.len() {
            if b[i] == b'+' {
                out.push(b' ');
                i += 1;
            } else if b[i] == b'%' && i + 2 < b.len() {
                if let Ok(hex) = std::str::from_utf8(&b[i + 1..i + 3]) {
                    if let Ok(val) = u8::from_str_radix(hex, 16) {
                        out.push(val);
                        i += 3;
                        continue;
                    }
                }
                out.push(b[i]);
                i += 1;
            } else {
                out.push(b[i]);
                i += 1;
            }
        }
        String::from_utf8_lossy(&out).into_owned()
    }

    fn json_escape(s: &str) -> String {
        s.replace('\\', "\\\\").replace('"', "\\\"")
    }

    fn serialize_state(state: &Mutex<PulihState>) -> String {
        let st = state.lock().unwrap();
        let p = core_bridge::resolve_palette(st.system, st.mode);
        let contrast = core_bridge::wcag_contrast(p.on_surface, p.surface);
        let trace_json: Vec<String> = st.trace_log.iter().map(|l| format!("\"{}\"", json_escape(l))).collect();
        format!(
            "{{\"system\":\"{}\",\"mode\":\"{}\",\"nav_mode\":\"{}\",\"screen\":{},\"screen_name\":\"{}\",\"sheet_open\":{},\"show_hitboxes\":{},\"wcag_surface\":{:.2},\"render_us\":{},\"last_hit\":\"{}\",\"last_action\":\"{}\",\"trace\":[{}]}}",
            st.system.as_str(),
            st.mode.as_str(),
            st.nav_mode.as_str(),
            st.screen,
            st.screen_name(),
            st.sheet_open,
            st.show_hitboxes,
            contrast,
            st.last_render_us,
            json_escape(&st.last_hit_id),
            json_escape(&st.last_action),
            trace_json.join(","),
        )
    }

    fn send_response(
        stream: &mut TcpStream,
        status: &str,
        content_type: &str,
        body: &[u8],
    ) -> std::io::Result<()> {
        send_response_extra(stream, status, content_type, "", body)
    }

    fn send_response_extra(
        stream: &mut TcpStream,
        status: &str,
        content_type: &str,
        extra_headers: &str,
        body: &[u8],
    ) -> std::io::Result<()> {
        let header = format!(
            "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n{extra_headers}Cache-Control: no-store\r\nConnection: close\r\n\r\n",
            body.len()
        );
        stream.write_all(header.as_bytes())?;
        stream.write_all(body)?;
        stream.flush()
    }

    const DEBUGGER_HTML: &str = r##"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>Pulih Recovery — 100% Pure-Rust Framebuffer Debugger</title>
<style>
  :root { color-scheme: dark; }
  body { margin: 0; font-family: ui-sans-serif, system-ui, -apple-system, sans-serif; background: #0e1015; color: #e8eaed; display: grid; grid-template-columns: 420px 1fr; min-height: 100vh; }
  .stage { display: flex; flex-direction: column; align-items: center; justify-content: center; padding: 20px; border-right: 1px solid #242936; gap: 10px; }
  canvas { width: 360px; height: 800px; border-radius: 32px; box-shadow: 0 24px 64px rgba(0,0,0,.65); border: 4px solid #2a3040; cursor: pointer; touch-action: none; image-rendering: auto; }
  .badge-bar { font-size: 11px; color: #9aa0a6; font-family: ui-monospace, monospace; }
  .panel { padding: 22px 26px; overflow-y: auto; }
  h1 { margin: 0 0 6px; font-size: 20px; letter-spacing: -.01em; }
  .sub { color: #9aa0a6; font-size: 13px; margin-bottom: 16px; }
  .controls { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 12px; }
  button { background: #1e2433; color: #e8eaed; border: 1px solid #343d54; border-radius: 999px; padding: 8px 14px; font-size: 13px; font-weight: 600; cursor: pointer; }
  button.active { background: #6750a4; border-color: #d0bcff; color: #fff; }
  .hud { display: grid; grid-template-columns: repeat(4, minmax(110px, 1fr)); gap: 10px; margin: 14px 0 16px; }
  .card { background: #161a24; border: 1px solid #252b3b; border-radius: 14px; padding: 11px 12px; }
  .k { font-size: 11px; color: #9aa0a6; text-transform: uppercase; letter-spacing: .04em; }
  .v { font-size: 16px; font-weight: 700; margin-top: 4px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .gallery { display: grid; grid-template-columns: repeat(auto-fill, minmax(165px, 1fr)); gap: 10px; margin-top: 10px; }
  .gallery a { text-decoration: none; color: #c7cdd8; font-size: 12px; background: #161a24; border: 1px solid #252b3b; border-radius: 12px; padding: 8px; display: block; }
  .gallery img { width: 100%; height: 112px; object-fit: contain; background: #0b0d12; border-radius: 8px; margin-bottom: 6px; }
  pre { background: #12151e; border: 1px solid #252b3b; border-radius: 12px; padding: 12px; font-size: 12px; max-height: 190px; overflow: auto; margin-top: 8px; line-height: 1.45; }
  #traceLog { color: #8be9fd; font-family: ui-monospace, SFMono-Regular, monospace; }
</style>
</head>
<body>
  <div class="stage">
    <canvas id="phone" width="540" height="1200"></canvas>
    <div class="badge-bar">100% Pure-Rust RGBA Framebuffer (540x1200) · Click/Drag langsung di layar</div>
  </div>
  <div class="panel">
    <h1>Pulih / Yasvara M3E — 100% Identical Rust Debugger</h1>
    <div class="sub">Panel kiri nge-blit framebuffer RGBA asli dari <code>yasvara-m3e-core</code> (100% identik piksel-per-piksel dengan screenshot & target Poco F7)</div>
    <div class="controls">
      <button id="btnM3E" class="active">M3 Expressive</button>
      <button id="btnIOS">iOS Style</button>
      <button id="btnDark" class="active">Dark Mode</button>
      <button id="btnLight">Light Mode</button>
      <button id="btnHitbox">Hitboxes: OFF</button>
      <button id="btnSheet">OTA Sheet: OFF</button>
      <button id="btnAnim" class="active">Live Anim: ON</button>
      <button id="btnNavMode">Nav: Gesture</button>
      <button id="btnBackGesture">Back Gesture</button>
    </div>
    <div class="controls">
      <button id="scr0" class="active">Screen: Home</button>
      <button id="scr1">1: Files</button>
      <button id="scr2">2: Browser</button>
      <button id="scr3">3: Shell</button>
      <button id="scr4">4: Settings</button>
      <button id="scr5">5: OTA Flash</button>
      <button id="scr6">6: Wipe</button>
      <button id="scr7">7: Backup</button>
      <button id="scr8">8: ADB</button>
    </div>
    <div class="controls" style="margin-top:6px;">
      <input id="urlInput" type="text" value="pulih://home" placeholder="Enter URL (http://... or pulih://home, pulih://ota, pulih://docs, pulih://device)" style="flex:1;min-width:220px;padding:7px 11px;border-radius:10px;border:1px solid #35394a;background:#161922;color:#e8eaf6;font-family:monospace;font-size:12px;" />
      <button id="btnGoUrl">Open in Rust Browser</button>
    </div>
    <div class="hud">
      <div class="card"><div class="k">Renderer</div><div class="v" id="hudPipe">Rust RGBA</div></div>
      <div class="card"><div class="k">Rust Frame</div><div class="v" id="hudMs">-- ms</div></div>
      <div class="card"><div class="k">WCAG Surface</div><div class="v" id="hudWcag">--</div></div>
      <div class="card"><div class="k">Last Hit / Action</div><div class="v" id="hudAction">Ready</div></div>
    </div>
    <div class="k">Live Recovery Touch & State Trace</div>
    <pre id="traceLog">Initializing Pure-Rust framebuffer...</pre>
    <div class="k" style="margin-top:14px;">Rust-Rendered Headless Audit PNGs</div>
    <div class="gallery">
      <a href="/preview/01_pulih_m3e_dark.png" target="_blank"><img src="/preview/01_pulih_m3e_dark.png"/>01 M3E Dark</a>
      <a href="/preview/02_pulih_m3e_light.png" target="_blank"><img src="/preview/02_pulih_m3e_light.png"/>02 M3E Light</a>
      <a href="/preview/03_pulih_ios_dark.png" target="_blank"><img src="/preview/03_pulih_ios_dark.png"/>03 iOS Dark</a>
      <a href="/preview/04_pulih_ios_light.png" target="_blank"><img src="/preview/04_pulih_ios_light.png"/>04 iOS Light</a>
      <a href="/preview/05_shapes_icons_gallery.png" target="_blank"><img src="/preview/05_shapes_icons_gallery.png"/>05 Shapes & Icons</a>
      <a href="/preview/06_spring_motion_audit.png" target="_blank"><img src="/preview/06_spring_motion_audit.png"/>06 Spring Curves</a>
    </div>
    <div class="k" style="margin-top:14px;">Live Numerical Audit JSON</div>
    <pre id="auditJson">Loading...</pre>
  </div>
<script>
const canvas = document.getElementById('phone');
const ctx = canvas.getContext('2d');
let dragging = false;
let busy = false;
let animBusy = false;
let liveAnim = true;
let state = null;

async function blitRustFrame(tick = false) {
  const url = tick ? '/api/frame.rgba?tick=1&t=' + Date.now() : '/api/frame.rgba?t=' + Date.now();
  const res = await fetch(url);
  const us = Number(res.headers.get('X-Render-Us') || 0);
  const buf = await res.arrayBuffer();
  const img = new ImageData(new Uint8ClampedArray(buf), 540, 1200);
  ctx.putImageData(img, 0, 0);
  document.getElementById('hudMs').textContent = (us / 1000).toFixed(2) + ' ms';
}

function animLoop() {
  if (liveAnim && !animBusy && !busy) {
    animBusy = true;
    blitRustFrame(true).catch(() => {}).finally(() => { animBusy = false; });
  }
  requestAnimationFrame(animLoop);
}

function applyHud(st) {
  state = st;
  document.getElementById('hudWcag').textContent = st.wcag_surface.toFixed(2) + ':1';
  document.getElementById('hudAction').textContent = st.last_action;
  document.getElementById('btnM3E').classList.toggle('active', st.system !== 'IosStyle');
  document.getElementById('btnIOS').classList.toggle('active', st.system === 'IosStyle');
  document.getElementById('btnDark').classList.toggle('active', st.mode === 'Dark');
  document.getElementById('btnLight').classList.toggle('active', st.mode === 'Light');
  const hb = document.getElementById('btnHitbox');
  hb.textContent = 'Hitboxes: ' + (st.show_hitboxes ? 'ON' : 'OFF');
  hb.classList.toggle('active', st.show_hitboxes);
  const sh = document.getElementById('btnSheet');
  sh.textContent = 'OTA Sheet: ' + (st.sheet_open ? 'OPEN' : 'OFF');
  sh.classList.toggle('active', st.sheet_open);
  const navBtn = document.getElementById('btnNavMode');
  const is3Btn = st.nav_mode === 'three_button';
  navBtn.textContent = is3Btn ? 'Nav: 3-Btn' : 'Nav: Gesture';
  navBtn.classList.toggle('active', is3Btn);
  for (let i = 0; i < 9; i++) {
    const el = document.getElementById('scr' + i);
    if (el) el.classList.toggle('active', st.screen === i);
  }
  const logEl = document.getElementById('traceLog');
  logEl.textContent = st.trace.join('\n');
  logEl.scrollTop = logEl.scrollHeight;
}

async function sendEvent(params) {
  const res = await fetch('/api/event', { method: 'POST', body: params });
  applyHud(await res.json());
  await blitRustFrame();
}

async function sendTouch(type, e) {
  if (type === 'move' && busy) return;
  busy = true;
  try {
    const r = canvas.getBoundingClientRect();
    const x = (e.clientX - r.left) * (540 / r.width);
    const y = (e.clientY - r.top) * (1200 / r.height);
    const res = await fetch('/api/touch', { method: 'POST', body: `type=${type}&x=${x.toFixed(1)}&y=${y.toFixed(1)}` });
    applyHud(await res.json());
    await blitRustFrame();
  } finally {
    busy = false;
  }
}

canvas.addEventListener('pointerdown', e => { dragging = true; sendTouch('down', e); });
canvas.addEventListener('pointermove', e => { if (dragging) sendTouch('move', e); });
window.addEventListener('pointerup', e => {
  if (dragging) {
    dragging = false;
    sendTouch('up', e);
  }
});

document.getElementById('btnM3E').onclick = () => sendEvent('system=m3e');
document.getElementById('btnIOS').onclick = () => sendEvent('system=ios');
document.getElementById('btnDark').onclick = () => sendEvent('mode=dark');
document.getElementById('btnLight').onclick = () => sendEvent('mode=light');
document.getElementById('btnHitbox').onclick = () => sendEvent('hitboxes=' + (state && state.show_hitboxes ? '0' : '1'));
document.getElementById('btnSheet').onclick = () => sendEvent('sheet=' + (state && state.sheet_open ? '0' : '1'));
document.getElementById('btnAnim').onclick = () => {
  liveAnim = !liveAnim;
  const b = document.getElementById('btnAnim');
  b.textContent = 'Live Anim: ' + (liveAnim ? 'ON' : 'OFF');
  b.classList.toggle('active', liveAnim);
};
document.getElementById('btnNavMode').onclick = () => sendEvent('nav=' + (state && state.nav_mode === 'three_button' ? 'gesture' : '3btn'));
document.getElementById('btnBackGesture').onclick = () => sendEvent('gesture=back');
for (let i = 0; i < 9; i++) {
  const el = document.getElementById('scr' + i);
  if (el) el.onclick = () => sendEvent('screen=' + i);
}
const goUrl = () => {
  const u = document.getElementById('urlInput').value.trim();
  if (u) sendEvent('url=' + encodeURIComponent(u));
};
document.getElementById('btnGoUrl').onclick = goUrl;
document.getElementById('urlInput').addEventListener('keydown', e => { if (e.key === 'Enter') goUrl(); });

(async function init() {
  const stRes = await fetch('/api/state');
  applyHud(await stRes.json());
  await blitRustFrame();
  const aud = await fetch('/api/audit.json');
  document.getElementById('auditJson').textContent = await aud.text();
  requestAnimationFrame(animLoop);
})();
</script>
</body>
</html>
"##;
}

fn print_usage() {
    println!("m3e-preview — Yasvara M3E Pure-Rust No-Phone Visual Debugger & Auditor");
    println!("Usage:");
    println!("  m3e-preview --audit-dir <DIR> [--json-only]");
    println!("  m3e-preview --serve <HOST:PORT>   (default: 127.0.0.1:8788)");
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || args.iter().any(|a| a == "-h" || a == "--help") {
        print_usage();
        return;
    }

    let mut audit_dir: Option<PathBuf> = None;
    let mut serve_addr: Option<String> = None;
    let mut json_only = false;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--audit-dir" => {
                if i + 1 >= args.len() {
                    eprintln!("error: --audit-dir requires a directory path");
                    process::exit(2);
                }
                audit_dir = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--serve" => {
                if i + 1 < args.len() && !args[i + 1].starts_with("--") {
                    serve_addr = Some(args[i + 1].clone());
                    i += 2;
                } else {
                    serve_addr = Some("127.0.0.1:8788".to_string());
                    i += 1;
                }
            }
            "--json-only" => {
                json_only = true;
                i += 1;
            }
            other => {
                eprintln!("error: unrecognized argument '{other}'");
                print_usage();
                process::exit(2);
            }
        }
    }

    if let Some(dir) = audit_dir {
        if let Err(e) = run_headless_audit(&dir, json_only) {
            eprintln!("audit failed: {e}");
            process::exit(1);
        }
    }

    if let Some(addr) = serve_addr {
        if let Err(e) = server::serve(&addr) {
            eprintln!("server failed: {e}");
            process::exit(1);
        }
    }
}

#[cfg(test)]
mod qa_hitbox_tests {
    use super::*;

    fn assert_frame_clean(label: &str, st: &PulihState) {
        let (_c, hb) = render_pulih_frame(st);
        let overlaps = hb.find_overlaps();
        assert!(
            overlaps.is_empty(),
            "[{label}] same-layer hitbox overlaps: {overlaps:?}"
        );
        for b in &hb.boxes {
            assert!(
                b.w > 0.0
                    && b.h > 0.0
                    && b.x >= 0.0
                    && b.y >= 0.0
                    && b.x + b.w <= PHONE_W as f32 + 0.01
                    && b.y + b.h <= PHONE_H as f32 + 0.01,
                "[{label}] hitbox `{}` out of bounds: ({}, {}, {}, {})",
                b.id,
                b.x,
                b.y,
                b.w,
                b.h
            );
        }
    }

    #[test]
    fn qa_all_screens_themes_and_overlays_hitboxes() {
        let themes = [
            (UiSystem::M3Expressive, UiMode::Dark, "M3E-Dark"),
            (UiSystem::M3Expressive, UiMode::Light, "M3E-Light"),
            (UiSystem::IosStyle, UiMode::Dark, "iOS-Dark"),
            (UiSystem::IosStyle, UiMode::Light, "iOS-Light"),
        ];
        let mut checked = 0usize;

        // 9 screens x 4 themes x 2 NavModes = 72 base frames
        for nav_mode in [NavMode::Gesture, NavMode::ThreeButton] {
            for (sys, mode, tname) in themes {
                for screen in 0..9 {
                    let mut st = PulihState::preset_m3e_dark();
                    st.system = sys;
                    st.mode = mode;
                    st.nav_mode = nav_mode;
                    st.screen = screen;
                    st.sheet_open = false;
                    st.recents_open = false;
                    assert_frame_clean(
                        &format!("{tname}/{}/screen_{screen}", nav_mode.as_str()),
                        &st,
                    );
                    checked += 1;
                }
            }
        }

        // Recents App Switcher overlay (Layer 1) + 3-Button Navbar (Layer 0)
        for (sys, mode, tname) in themes {
            let mut st = PulihState::preset_m3e_dark();
            st.system = sys;
            st.mode = mode;
            st.nav_mode = NavMode::ThreeButton;
            st.screen = 4;
            st.recents_open = true;
            assert_frame_clean(&format!("{tname}/RecentsOverlay"), &st);
            checked += 1;
        }

        // Extra Files states: 1-Pane, 2-Pane, ActionSheet, ChmodSheet
        for dual in [false, true] {
            let mut st = PulihState::preset_m3e_dark();
            st.screen = 1;
            st.fm.dual_pane = dual;
            assert_frame_clean(&format!("Files/dual_{dual}"), &st);
            checked += 1;
        }
        {
            let mut st = PulihState::preset_m3e_dark();
            st.screen = 1;
            st.fm.open_action_sheet();
            assert_frame_clean("Files/ActionSheet", &st);
            checked += 1;
        }
        {
            let mut st = PulihState::preset_m3e_dark();
            st.screen = 1;
            st.fm.open_chmod_sheet();
            assert_frame_clean("Files/ChmodSheet", &st);
            checked += 1;
        }
        // Full-Screen Browser with URL picker open (both Gesture & ThreeButton)
        for nav_mode in [NavMode::Gesture, NavMode::ThreeButton] {
            let mut st = PulihState::preset_m3e_dark();
            st.screen = 2;
            st.nav_mode = nav_mode;
            st.browser.url_picker_open = true;
            assert_frame_clean(&format!("Browser/UrlPicker/{}", nav_mode.as_str()), &st);
            checked += 1;
        }
        assert!(checked >= 72, "expected >= 72 QA frames, checked {checked}");
    }

    #[test]
    fn qa_zero_obsolete_mt_strings() {
        let src_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let forbidden = [
            concat!("MT", " FILES"),
            concat!("MT", " RECOVERY"),
            concat!("MT", " Manager"),
            concat!("Mt", "FileManager"),
            concat!("mt", "_fm"),
        ];
        for entry in fs::read_dir(&src_dir).expect("read src dir") {
            let path = entry.expect("dir entry").path();
            if path.extension().and_then(|s| s.to_str()) != Some("rs") {
                continue;
            }
            let content = fs::read_to_string(&path).expect("read rs");
            for pat in forbidden {
                assert!(
                    !content.contains(pat),
                    "Forbidden legacy string `{pat}` found in {}",
                    path.display()
                );
            }
        }
    }
}
