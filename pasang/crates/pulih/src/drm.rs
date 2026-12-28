// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Pure-Rust triple-buffered non-blocking atomic DRM/KMS backend for `Pulih`
//! (`SPEC-0051` §5.3), backed directly by `pulih_sys::drm::DrmDevice` (zero C++ shim!).

use pulih_gfx::Surface;
#[cfg(target_os = "android")]
use pulih_sys::drm::DrmDevice;

/// Number of dumb buffers in the triple-buffered swapchain.
pub const SWAPCHAIN_BUFFERS: usize = 3;

/// Exec stock `/system/bin/fastbootd` (ultimate unbrick layer).
pub fn exec_fastbootd() -> i32 {
    #[cfg(target_os = "android")]
    {
        pulih_sys::proc_exec::exec_fastbootd()
    }
    #[cfg(not(target_os = "android"))]
    {
        -1
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DrmBackendKind {
    QtiSdeAtomic,
    GenericKmsAtomic,
    HeadlessFallback,
}

/// Manages triple-buffered swapchain state, live refresh-rate switching, and
/// modeset discipline (`ALLOW_MODESET` once on init/refresh/unblank, 0 FPS idle).
pub struct DisplayEngine {
    pub kind: DrmBackendKind,
    pub width: u32,
    pub height: u32,
    pub stride_px: u32,
    pub refresh_hz: u32,
    pub modeset_done: bool,
    pub blanked: bool,
    pub current_buf: usize,
    pub flip_count: u64,
    pub surface: Surface,
    #[cfg(target_os = "android")]
    drm_dev: Option<DrmDevice>,
}

impl DisplayEngine {
    /// Attempt hardware atomic DRM init on Android; fall back cleanly to headless
    /// `fallback_w × fallback_h` if DRM is absent so recovery never crashes.
    pub fn open_or_fallback(fallback_w: u32, fallback_h: u32, target_hz: u32) -> Self {
        #[cfg(target_os = "android")]
        {
            if let Ok(dev) = DrmDevice::init(target_hz) {
                let info = dev.info();
                if info.width > 0 && info.height > 0 {
                    return Self {
                        kind: if info.num_lms >= 1 {
                            DrmBackendKind::QtiSdeAtomic
                        } else {
                            DrmBackendKind::GenericKmsAtomic
                        },
                        width: info.width,
                        height: info.height,
                        stride_px: info.stride_px.max(info.width),
                        refresh_hz: info.refresh_hz.max(60),
                        modeset_done: false,
                        blanked: false,
                        current_buf: 0,
                        flip_count: 0,
                        surface: Surface::new(info.width, info.height),
                        drm_dev: Some(dev),
                    };
                }
            }
        }
        let _ = target_hz;
        Self::new_headless(fallback_w, fallback_h, target_hz.max(60))
    }

    /// Initialize a headless/fallback display engine (always succeeds; zero crash risk).
    pub fn new_headless(width: u32, height: u32, refresh_hz: u32) -> Self {
        Self {
            kind: DrmBackendKind::HeadlessFallback,
            width,
            height,
            stride_px: width,
            refresh_hz,
            modeset_done: false,
            blanked: false,
            current_buf: 0,
            flip_count: 0,
            surface: Surface::new(width, height),
            #[cfg(target_os = "android")]
            drm_dev: None,
        }
    }

    /// Returns the physical display resolution `(width, height)`.
    #[inline]
    pub fn info(&self) -> (u32, u32) {
        (self.width, self.height)
    }

    /// Returns whether the next atomic commit requires `DRM_MODE_ATOMIC_ALLOW_MODESET`.
    pub fn next_commit_needs_modeset(&self) -> bool {
        !self.modeset_done
    }

    /// Switch live panel refresh rate (e.g. `120 Hz` <-> `60 Hz` for Powersave).
    pub fn set_refresh_hz(&mut self, hz: u32) {
        if hz == self.refresh_hz {
            return;
        }
        #[cfg(target_os = "android")]
        if let Some(dev) = self.drm_dev.as_mut() {
            if let Ok(actual) = dev.set_refresh(hz) {
                if actual > 0 {
                    self.refresh_hz = actual;
                    self.modeset_done = false;
                    return;
                }
            }
        }
        self.refresh_hz = hz;
        self.modeset_done = false;
    }

    /// Copy dirty frame into the mapped DRM dumb buffer and submit a non-blocking
    /// atomic page flip. Does nothing when `surface.dirty` is empty (0 FPS idle!).
    pub fn present(&mut self) -> usize {
        if self.surface.dirty.is_empty() || self.blanked {
            return self.current_buf;
        }

        #[cfg(target_os = "android")]
        if let Some(dev) = self.drm_dev.as_mut() {
            let dst = dev.backbuffer_mut();
            let w = self.width as usize;
            let h = self.height as usize;
            let dst_stride = self.stride_px as usize;
            let src_stride = self.surface.stride_px as usize;
            if dst_stride == src_stride && dst.len() >= w * h && self.surface.pixels.len() >= w * h
            {
                dst[..w * h].copy_from_slice(&self.surface.pixels[..w * h]);
            } else {
                for y in 0..h {
                    let s0 = y * src_stride;
                    let d0 = y * dst_stride;
                    if s0 + w <= self.surface.pixels.len() && d0 + w <= dst.len() {
                        dst[d0..d0 + w].copy_from_slice(&self.surface.pixels[s0..s0 + w]);
                    }
                }
            }
            let _ = dev.flip();
        }

        self.modeset_done = true;
        let presented = self.current_buf;
        self.current_buf = (self.current_buf + 1) % SWAPCHAIN_BUFFERS;
        self.flip_count += 1;
        self.surface.clear_dirty();
        presented
    }

    /// Zero-copy direct-to-DRM present helper for 120Hz RGBA UI rendering.
    ///
    /// - When backed by a live `DrmDevice` (`QtiSdeAtomic` / `GenericKmsAtomic`),
    ///   scales and converts `src_rgba` (`src_w x src_h`) directly into the mapped
    ///   DRM dumb backbuffer via `fast_blit_rgba_to_xbgr8888_scaled` (eliminating
    ///   the intermediate 14.19 MB copy through `self.surface.pixels`), then submits
    ///   a non-blocking atomic page flip via `dev.flip()`.
    /// - On fallback / fbdev / headless backends, blits into `self.surface.pixels`
    ///   and calls `self.present()`.
    ///
    /// Returns `Ok((blit_us, flip_us))` in microseconds.
    pub fn blit_and_present_rgba(
        &mut self,
        src_rgba: &[u8],
        src_w: usize,
        src_h: usize,
    ) -> Result<(u64, u64), String> {
        if self.blanked {
            return Ok((0, 0));
        }

        #[cfg(target_os = "android")]
        if let Some(dev) = self.drm_dev.as_mut() {
            let w = self.width;
            let h = self.height;
            let stride = self.stride_px.max(w);

            let t0 = std::time::Instant::now();
            crate::m3e_ui::physics::fast_blit_rgba_to_xbgr8888_scaled(
                src_rgba,
                src_w as u32,
                src_h as u32,
                dev.backbuffer_mut(),
                w,
                h,
                stride,
            );
            let blit_us = t0.elapsed().as_micros() as u64;

            let t1 = std::time::Instant::now();
            dev.flip()?;
            let flip_us = t1.elapsed().as_micros() as u64;

            self.modeset_done = true;
            self.current_buf = (self.current_buf + 1) % SWAPCHAIN_BUFFERS;
            self.flip_count += 1;
            self.surface.clear_dirty();
            return Ok((blit_us, flip_us));
        }

        let t0 = std::time::Instant::now();
        let surf_w = self.surface.width;
        let surf_h = self.surface.height;
        let surf_stride = self.surface.stride_px.max(surf_w);
        crate::m3e_ui::physics::fast_blit_rgba_to_xbgr8888_scaled(
            src_rgba,
            src_w as u32,
            src_h as u32,
            &mut self.surface.pixels,
            surf_w,
            surf_h,
            surf_stride,
        );
        let blit_us = t0.elapsed().as_micros() as u64;

        let t1 = std::time::Instant::now();
        self.surface.dirty = self.surface.full_bounds();
        let _ = self.present();
        let flip_us = t1.elapsed().as_micros() as u64;

        Ok((blit_us, flip_us))
    }

    /// Exact 2x2 NEON integer upscale RGBA8 -> XBGR8888 WC streaming blit +
    /// hardware VSync-paced atomic page flip (`DrmDevice::flip_vsync`).
    ///
    /// Returns `Ok((blit_us, flip_us, vblank_ns))`.
    pub fn blit_2x2_and_present_vsync(
        &mut self,
        rgba: &[u8],
        src_w: usize,
        src_h: usize,
        damage: Option<(u32, u32, u32, u32)>,
    ) -> Result<(u64, u64, u64), String> {
        if self.blanked {
            return Ok((0, 0, pulih_sys::rt_sched::monotonic_ns()));
        }

        let dirty_y_range = damage.map(|(_, dy, _, dh)| {
            let y0 = (dy as usize) / 2;
            let y1 = (dy.saturating_add(dh) as usize).div_ceil(2);
            (y0, y1)
        });

        #[cfg(target_os = "android")]
        if let Some(dev) = self.drm_dev.as_mut() {
            let w = self.width as usize;
            let h = self.height as usize;
            let stride = self.stride_px.max(self.width) as usize;

            let t0 = std::time::Instant::now();
            crate::m3e_ui::neon_blit::blit_2x2_rgba_to_xbgr8888_wc(
                rgba,
                src_w,
                src_h,
                dev.backbuffer_mut(),
                w,
                h,
                stride,
                dirty_y_range,
            );
            let blit_us = t0.elapsed().as_micros() as u64;

            let t1 = std::time::Instant::now();
            let vblank_ns = dev.flip_vsync(damage)?;
            let flip_us = t1.elapsed().as_micros() as u64;

            self.modeset_done = true;
            self.current_buf = (self.current_buf + 1) % SWAPCHAIN_BUFFERS;
            self.flip_count += 1;
            self.surface.clear_dirty();
            return Ok((blit_us, flip_us, vblank_ns));
        }

        let t0 = std::time::Instant::now();
        let surf_w = self.surface.width as usize;
        let surf_h = self.surface.height as usize;
        let surf_stride = self.surface.stride_px.max(self.surface.width) as usize;
        crate::m3e_ui::neon_blit::blit_2x2_rgba_to_xbgr8888_wc(
            rgba,
            src_w,
            src_h,
            &mut self.surface.pixels,
            surf_w,
            surf_h,
            surf_stride,
            dirty_y_range,
        );
        let blit_us = t0.elapsed().as_micros() as u64;

        let t1 = std::time::Instant::now();
        self.surface.dirty = self.surface.full_bounds();
        let _ = self.present();
        let vblank_ns = pulih_sys::rt_sched::monotonic_ns();
        let flip_us = t1.elapsed().as_micros() as u64;

        Ok((blit_us, flip_us, vblank_ns))
    }

    /// Direct 1:1 RGBA8 -> XBGR8888 Write-Combined (WC) streaming copy +
    /// hardware VSync-paced atomic page flip (`DrmDevice::flip_vsync`).
    ///
    /// Returns `Ok((blit_us, flip_us, vblank_ns))`.
    pub fn blit_1x1_and_present_vsync(
        &mut self,
        rgba: &[u8],
        src_w: usize,
        src_h: usize,
        damage: Option<(u32, u32, u32, u32)>,
    ) -> Result<(u64, u64, u64), String> {
        if self.blanked {
            return Ok((0, 0, pulih_sys::rt_sched::monotonic_ns()));
        }

        let dirty_y_range = damage.map(|(_, dy, _, dh)| {
            let y0 = dy as usize;
            let y1 = dy.saturating_add(dh) as usize;
            (y0, y1)
        });

        #[cfg(target_os = "android")]
        if let Some(dev) = self.drm_dev.as_mut() {
            let w = self.width as usize;
            let h = self.height as usize;
            let stride = self.stride_px.max(self.width) as usize;

            let t0 = std::time::Instant::now();
            blit_1x1_rgba_to_xbgr8888_wc(
                rgba,
                src_w,
                src_h,
                dev.backbuffer_mut(),
                w,
                h,
                stride,
                dirty_y_range,
            );
            let blit_us = t0.elapsed().as_micros() as u64;

            let t1 = std::time::Instant::now();
            let vblank_ns = dev.flip_vsync(damage)?;
            let flip_us = t1.elapsed().as_micros() as u64;

            self.modeset_done = true;
            self.current_buf = (self.current_buf + 1) % SWAPCHAIN_BUFFERS;
            self.flip_count += 1;
            self.surface.clear_dirty();
            return Ok((blit_us, flip_us, vblank_ns));
        }

        let t0 = std::time::Instant::now();
        let surf_w = self.surface.width as usize;
        let surf_h = self.surface.height as usize;
        let surf_stride = self.surface.stride_px.max(self.surface.width) as usize;
        blit_1x1_rgba_to_xbgr8888_wc(
            rgba,
            src_w,
            src_h,
            &mut self.surface.pixels,
            surf_w,
            surf_h,
            surf_stride,
            dirty_y_range,
        );
        let blit_us = t0.elapsed().as_micros() as u64;

        let t1 = std::time::Instant::now();
        self.surface.dirty = self.surface.full_bounds();
        let _ = self.present();
        let vblank_ns = pulih_sys::rt_sched::monotonic_ns();
        let flip_us = t1.elapsed().as_micros() as u64;

        Ok((blit_us, flip_us, vblank_ns))
    }

    /// Blank / unblank OLED screen (`ACTIVE=0/1`).
    pub fn set_blank(&mut self, blank: bool) {
        if self.blanked == blank {
            return;
        }
        #[cfg(target_os = "android")]
        if let Some(dev) = self.drm_dev.as_mut() {
            let _ = dev.set_blank(blank);
        }
        self.blanked = blank;
        if !blank {
            self.modeset_done = false;
        }
    }

    pub fn blank(&mut self) {
        self.set_blank(true);
    }

    /// Release DRM master lock so another DRM client (e.g. `fastbootd` or external tool)
    /// can take ownership of `/dev/dri/card0` cleanly.
    pub fn drop_master(&mut self) {
        #[cfg(target_os = "android")]
        if let Some(dev) = self.drm_dev.as_ref() {
            let _ = dev.drop_master();
        }
    }

    /// Re-acquire DRM master lock and force a clean modeset on the next present.
    pub fn set_master(&mut self) {
        #[cfg(target_os = "android")]
        if let Some(dev) = self.drm_dev.as_ref() {
            let _ = dev.set_master();
        }
        self.modeset_done = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pulih_gfx::Color;

    #[test]
    fn modeset_only_once_zero_flips_when_idle_and_refresh_switch() {
        let mut disp = DisplayEngine::new_headless(1280, 2772, 120);
        assert!(disp.next_commit_needs_modeset());

        disp.surface.clear(Color::BLACK);
        assert_eq!(disp.present(), 0);
        assert!(!disp.next_commit_needs_modeset());
        assert_eq!(disp.flip_count, 1);

        assert_eq!(disp.present(), 1);
        assert_eq!(disp.flip_count, 1);

        disp.set_refresh_hz(60);
        assert_eq!(disp.refresh_hz, 60);
        assert!(disp.next_commit_needs_modeset());

        disp.surface.clear(Color::WHITE);
        assert_eq!(disp.present(), 1);
        disp.surface.clear(Color::BLACK);
        assert_eq!(disp.present(), 2);
        disp.surface.clear(Color::WHITE);
        assert_eq!(disp.present(), 0);
        assert_eq!(disp.flip_count, 4);

        disp.set_blank(true);
        disp.surface.clear(Color::BLACK);
        assert_eq!(disp.present(), 1);
        assert_eq!(disp.flip_count, 4);
        disp.set_blank(false);
        assert!(disp.next_commit_needs_modeset());
    }

    #[test]
    fn blit_and_present_rgba_updates_headless_surface_and_respects_blank() {
        let mut disp = DisplayEngine::new_headless(8, 8, 120);
        // 2x2 solid RGBA pixel [R=0x12, G=0x34, B=0x56, A=0xFF] -> XBGR8888 0xFF563412
        let src_rgba = [0x12u8, 0x34, 0x56, 0xFF].repeat(4);
        let (_blit_us, _flip_us) = disp
            .blit_and_present_rgba(&src_rgba, 2, 2)
            .expect("headless blit_and_present_rgba must succeed");
        assert_eq!(disp.flip_count, 1);
        assert!(!disp.next_commit_needs_modeset());
        assert_eq!(disp.surface.pixels[0], 0xFF56_3412);
        assert_eq!(disp.surface.pixels[63], 0xFF56_3412);

        disp.set_blank(true);
        let (b_us, f_us) = disp
            .blit_and_present_rgba(&src_rgba, 2, 2)
            .expect("blanked blit_and_present_rgba must be a no-op");
        assert_eq!((b_us, f_us), (0, 0));
        assert_eq!(disp.flip_count, 1);
    }

    #[test]
    fn blit_2x2_and_1x1_present_vsync_update_headless_surface() {
        let mut disp = DisplayEngine::new_headless(8, 8, 120);
        assert_eq!(disp.info(), (8, 8));

        // 4x4 RGBA -> 8x8 XBGR8888 via 2x2 NEON blitter
        let src_4x4 = [0x11u8, 0x22, 0x33, 0xAA].repeat(16);
        let (_b, _f, vblank_2x2) = disp
            .blit_2x2_and_present_vsync(&src_4x4, 4, 4, None)
            .expect("2x2 vsync blit must succeed");
        assert!(vblank_2x2 > 0);
        assert_eq!(disp.flip_count, 1);
        assert_eq!(disp.surface.pixels[0], 0xFF33_2211);
        assert_eq!(disp.surface.pixels[63], 0xFF33_2211);

        // 8x8 RGBA -> 8x8 XBGR8888 via 1x1 WC streaming blitter
        let src_8x8 = [0x44u8, 0x55, 0x66, 0x77].repeat(64);
        let (_b, _f, vblank_1x1) = disp
            .blit_1x1_and_present_vsync(&src_8x8, 8, 8, Some((0, 0, 8, 8)))
            .expect("1x1 vsync blit must succeed");
        assert!(vblank_1x1 >= vblank_2x2);
        assert_eq!(disp.flip_count, 2);
        assert_eq!(disp.surface.pixels[0], 0xFF66_5544);
        assert_eq!(disp.surface.pixels[63], 0xFF66_5544);
    }
}

/// Direct 1:1 RGBA8 -> XBGR8888 (`0xFF_BB_GG_RR`) streaming blitter with L1
/// stack staging for Write-Combined (WC) DRM/KMS framebuffers (zero WC reads).
#[allow(clippy::too_many_arguments)]
fn blit_1x1_rgba_to_xbgr8888_wc(
    src_rgba: &[u8],
    src_w: usize,
    src_h: usize,
    dst_xbgr: &mut [u32],
    dst_w: usize,
    dst_h: usize,
    dst_stride_px: usize,
    dirty_y_range: Option<(usize, usize)>,
) {
    const LINE_BUF_PX: usize = 2048;

    if src_w == 0 || src_h == 0 || dst_w == 0 || dst_h == 0 || dst_stride_px == 0 {
        return;
    }
    let Some(src_row_bytes) = src_w.checked_mul(4) else {
        return;
    };
    let eff_dst_h = dst_h.min(dst_xbgr.len() / dst_stride_px);
    let max_h = src_h
        .min(src_rgba.len() / src_row_bytes)
        .min(eff_dst_h);
    let copy_w = src_w.min(dst_w).min(dst_stride_px);
    if max_h == 0 || copy_w == 0 {
        return;
    }

    let (raw_y0, raw_y1) = dirty_y_range.unwrap_or((0, max_h));
    let y_start = raw_y0.min(max_h);
    let y_end = raw_y1.min(max_h);
    if y_start >= y_end {
        return;
    }

    let mut line_buf = [0u32; LINE_BUF_PX];
    for y in y_start..y_end {
        let src_row = &src_rgba[y * src_row_bytes..y * src_row_bytes + copy_w * 4];
        let dst_row_off = y * dst_stride_px;
        let mut x = 0usize;
        while x < copy_w {
            let chunk = (copy_w - x).min(LINE_BUF_PX);
            for i in 0..chunk {
                let off = (x + i) * 4;
                line_buf[i] = u32::from_le_bytes([
                    src_row[off],
                    src_row[off + 1],
                    src_row[off + 2],
                    src_row[off + 3],
                ]) | 0xFF00_0000;
            }
            dst_xbgr[dst_row_off + x..dst_row_off + x + chunk]
                .copy_from_slice(&line_buf[..chunk]);
            x += chunk;
        }
    }
}
