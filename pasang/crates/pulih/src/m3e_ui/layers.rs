// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Retained Layer Compositor (`RenderNode` / `CachedLayer`) and Triple-Buffered
//! Dirty-Rect Damage Tracker (`DamageRect` / `DamageTracker`) for Pulih
//! Recovery's M3E UI (`std`-only, zero external crates).

/// Maximum number of DRM/KMS swapchain buffers tracked simultaneously
/// (single, double, or triple buffering).
pub const MAX_BUFFERS: usize = 3;

// ============================================================================
// 1. Axis-Aligned Dirty Rectangle (`DamageRect`)
// ============================================================================

/// Axis-aligned integer bounding box representing a damaged screen region
/// in logical or physical pixel coordinates.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DamageRect {
    pub x: u32,
    pub y: u32,
    pub w: u32,
    pub h: u32,
}

impl DamageRect {
    /// Constructs a new `DamageRect` with the given origin and extents.
    #[inline]
    pub const fn new(x: u32, y: u32, w: u32, h: u32) -> Self {
        Self { x, y, w, h }
    }

    /// Returns an empty (zero-area) damage rectangle.
    #[inline]
    pub const fn empty() -> Self {
        Self {
            x: 0,
            y: 0,
            w: 0,
            h: 0,
        }
    }

    /// Returns a damage rectangle covering the entire surface `(0, 0, w, h)`.
    #[inline]
    pub const fn full(w: u32, h: u32) -> Self {
        Self { x: 0, y: 0, w, h }
    }

    /// Returns `true` if either width or height is zero.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.w == 0 || self.h == 0
    }

    /// Returns the smallest `DamageRect` enclosing both `self` and `other`.
    ///
    /// If either rectangle is empty, the other is returned unchanged (or
    /// `DamageRect::empty()` when both are empty).
    #[inline]
    pub fn union(self, other: DamageRect) -> DamageRect {
        if self.is_empty() {
            return if other.is_empty() {
                DamageRect::empty()
            } else {
                other
            };
        }
        if other.is_empty() {
            return self;
        }
        let x0 = self.x.min(other.x);
        let y0 = self.y.min(other.y);
        let x1 = self
            .x
            .saturating_add(self.w)
            .max(other.x.saturating_add(other.w));
        let y1 = self
            .y
            .saturating_add(self.h)
            .max(other.y.saturating_add(other.h));
        DamageRect {
            x: x0,
            y: y0,
            w: x1.saturating_sub(x0),
            h: y1.saturating_sub(y0),
        }
    }

    /// Clamps this rectangle to the surface bounds `[0, max_w) x [0, max_h)`.
    ///
    /// Returns `DamageRect::empty()` if the rectangle lies completely outside
    /// the surface or has zero area after clamping.
    #[inline]
    pub fn clamp(self, max_w: u32, max_h: u32) -> DamageRect {
        if self.is_empty() || max_w == 0 || max_h == 0 || self.x >= max_w || self.y >= max_h {
            return DamageRect::empty();
        }
        let x1 = self.x.saturating_add(self.w).min(max_w);
        let y1 = self.y.saturating_add(self.h).min(max_h);
        let w = x1.saturating_sub(self.x);
        let h = y1.saturating_sub(self.y);
        if w == 0 || h == 0 {
            DamageRect::empty()
        } else {
            DamageRect {
                x: self.x,
                y: self.y,
                w,
                h,
            }
        }
    }

    /// Returns the half-open vertical scanline range `Some((y_start, y_end))`
    /// covered by this rectangle, or `None` if it is empty.
    #[inline]
    pub fn y_range(&self) -> Option<(usize, usize)> {
        if self.is_empty() {
            None
        } else {
            Some((self.y as usize, self.y.saturating_add(self.h) as usize))
        }
    }

    /// Scales origin and dimensions by 2x (for 540x1200 logical -> 1080x2400
    /// physical HiDPI blitting), using saturating arithmetic.
    #[inline]
    pub fn scale_2x(&self) -> DamageRect {
        if self.is_empty() {
            DamageRect::empty()
        } else {
            DamageRect {
                x: self.x.saturating_mul(2),
                y: self.y.saturating_mul(2),
                w: self.w.saturating_mul(2),
                h: self.h.saturating_mul(2),
            }
        }
    }
}

// ============================================================================
// 2. Triple-Buffered DRM Damage Tracker (`DamageTracker`)
// ============================================================================

/// Per-buffer dirty-rectangle accumulator supporting up to 3 swapchain buffers
/// (`MAX_BUFFERS`).
///
/// Whenever a region is marked dirty, the rect is unioned into **every** active
/// buffer slot. Calling [`DamageTracker::take_damage_for_buffer`] returns and
/// clears only the target buffer's accumulated damage, ensuring that a region
/// painted onto buffer 0 is also blitted onto buffers 1 and 2 on their next
/// presentation turns (equivalent to classic `EGL_EXT_buffer_age` damage
/// accumulation, preventing stale-buffer ghosting).
#[derive(Clone, Debug)]
pub struct DamageTracker {
    screen_w: u32,
    screen_h: u32,
    buffer_count: usize,
    pending: [DamageRect; MAX_BUFFERS],
}

impl DamageTracker {
    /// Creates a new tracker for a surface of size `screen_w x screen_h` and
    /// `buffer_count` swapchain buffers (clamped to `1..=MAX_BUFFERS`).
    ///
    /// All buffer slots start marked with full-screen damage so each buffer
    /// receives a complete initial blit before incremental updates begin.
    pub fn new(screen_w: u32, screen_h: u32, buffer_count: usize) -> Self {
        let count = buffer_count.clamp(1, MAX_BUFFERS);
        let full = DamageRect::full(screen_w, screen_h);
        let mut pending = [DamageRect::empty(); MAX_BUFFERS];
        for slot in pending.iter_mut().take(count) {
            *slot = full;
        }
        Self {
            screen_w,
            screen_h,
            buffer_count: count,
            pending,
        }
    }

    /// Updates the tracked surface dimensions and marks all buffers fully dirty.
    pub fn resize(&mut self, screen_w: u32, screen_h: u32) {
        self.screen_w = screen_w;
        self.screen_h = screen_h;
        self.mark_full();
    }

    /// Accumulates `rect` (clamped to the surface bounds) into every active
    /// swapchain buffer's pending damage region.
    pub fn mark_dirty(&mut self, rect: DamageRect) {
        let clamped = rect.clamp(self.screen_w, self.screen_h);
        if clamped.is_empty() {
            return;
        }
        for slot in self.pending.iter_mut().take(self.buffer_count) {
            *slot = slot.union(clamped);
        }
    }

    /// Marks the entire surface dirty for all active swapchain buffers.
    pub fn mark_full(&mut self) {
        let full = DamageRect::full(self.screen_w, self.screen_h);
        for slot in self.pending.iter_mut().take(self.buffer_count) {
            *slot = full;
        }
    }

    /// Takes and resets the accumulated damage rectangle for swapchain buffer
    /// `buf_idx` (wrapped modulo `buffer_count`).
    ///
    /// Other buffers retain their accumulated damage until their own turn.
    pub fn take_damage_for_buffer(&mut self, buf_idx: usize) -> DamageRect {
        let idx = buf_idx % self.buffer_count;
        let rect = self.pending[idx];
        self.pending[idx] = DamageRect::empty();
        rect
    }

    /// Inspects the pending damage for `buf_idx` without clearing it.
    pub fn peek_damage_for_buffer(&self, buf_idx: usize) -> DamageRect {
        self.pending[buf_idx % self.buffer_count]
    }

    /// Returns `true` if any active swapchain buffer still has pending damage.
    pub fn has_pending_damage(&self) -> bool {
        self.pending
            .iter()
            .take(self.buffer_count)
            .any(|r| !r.is_empty())
    }
}

// ============================================================================
// 3. Offscreen Retained Pixel Cache (`CachedLayer`) & `RenderNode`
// ============================================================================

/// Offscreen RGBA8888 pixel cache for static or infrequently-changing UI chrome
/// (e.g. launcher wallpaper, top status bar, bottom dock / 3-button navbar).
#[derive(Clone, Debug, Default)]
pub struct CachedLayer {
    pub w: usize,
    pub h: usize,
    pub key: u64,
    pub pixels: Vec<u8>,
}

impl CachedLayer {
    /// Creates an empty, unpopulated layer cache.
    pub fn new() -> Self {
        Self::default()
    }

    /// Invalidates the cached content while retaining its backing allocation
    /// for reuse on the next capture.
    pub fn invalidate(&mut self) {
        self.w = 0;
        self.h = 0;
        self.key = 0;
    }

    /// Returns `true` if the cache holds valid pixel data matching `(w, h, key)`.
    #[inline]
    pub fn is_valid(&self, w: usize, h: usize, key: u64) -> bool {
        if w == 0 || h == 0 {
            return false;
        }
        let expected = match w.checked_mul(h).and_then(|px| px.checked_mul(4)) {
            Some(n) => n,
            None => return false,
        };
        self.w == w && self.h == h && self.key == key && self.pixels.len() == expected
    }

    /// Captures a rectangular sub-region `(src_x, src_y, w, h)` from `src_rgba`
    /// (dimensions `src_w x src_h`) into this layer cache under `key`.
    ///
    /// Out-of-bounds extents are clamped cleanly to the available source buffer.
    #[allow(clippy::too_many_arguments)]
    pub fn capture_region(
        &mut self,
        src_rgba: &[u8],
        src_w: usize,
        src_h: usize,
        src_x: usize,
        src_y: usize,
        w: usize,
        h: usize,
        key: u64,
    ) {
        if w == 0 || h == 0 || src_w == 0 || src_h == 0 {
            self.invalidate();
            return;
        }
        let src_stride = match src_w.checked_mul(4) {
            Some(s) if s > 0 => s,
            _ => {
                self.invalidate();
                return;
            }
        };
        let avail_h = src_h.min(src_rgba.len() / src_stride);
        if src_x >= src_w || src_y >= avail_h {
            self.invalidate();
            return;
        }

        let copy_w = w.min(src_w - src_x);
        let copy_h = h.min(avail_h - src_y);
        let dst_stride = match copy_w.checked_mul(4) {
            Some(s) => s,
            None => {
                self.invalidate();
                return;
            }
        };
        let total_bytes = match dst_stride.checked_mul(copy_h) {
            Some(n) => n,
            None => {
                self.invalidate();
                return;
            }
        };

        self.pixels.resize(total_bytes, 0);
        for row in 0..copy_h {
            let src_off = (src_y + row) * src_stride + src_x * 4;
            let dst_off = row * dst_stride;
            self.pixels[dst_off..dst_off + dst_stride]
                .copy_from_slice(&src_rgba[src_off..src_off + dst_stride]);
        }

        self.w = copy_w;
        self.h = copy_h;
        self.key = key;
    }

    /// Blits the cached pixels opaquely into `dst_rgba` at `(dst_x, dst_y)`
    /// using fast row-wise `copy_from_slice`.
    ///
    /// Clips cleanly against `dst_w`, `dst_h`, and `dst_rgba.len()`.
    pub fn blit_into(
        &self,
        dst_rgba: &mut [u8],
        dst_w: usize,
        dst_h: usize,
        dst_x: usize,
        dst_y: usize,
    ) {
        let Some((copy_w, copy_h, src_stride, dst_stride)) =
            self.clipped_blit_params(dst_rgba.len(), dst_w, dst_h, dst_x, dst_y)
        else {
            return;
        };

        let row_bytes = copy_w * 4;
        for row in 0..copy_h {
            let src_off = row * src_stride;
            let dst_off = (dst_y + row) * dst_stride + dst_x * 4;
            dst_rgba[dst_off..dst_off + row_bytes]
                .copy_from_slice(&self.pixels[src_off..src_off + row_bytes]);
        }
    }

    /// Composites the cached pixels over `dst_rgba` at `(dst_x, dst_y)` using
    /// straight-alpha source-over blending.
    ///
    /// Fully transparent pixels (`alpha == 0`) are skipped immediately, and
    /// fully opaque pixels (`alpha == 255`) take a direct 4-byte copy fast path.
    pub fn composite_over(
        &self,
        dst_rgba: &mut [u8],
        dst_w: usize,
        dst_h: usize,
        dst_x: usize,
        dst_y: usize,
    ) {
        let Some((copy_w, copy_h, src_stride, dst_stride)) =
            self.clipped_blit_params(dst_rgba.len(), dst_w, dst_h, dst_x, dst_y)
        else {
            return;
        };

        for row in 0..copy_h {
            let src_row_off = row * src_stride;
            let dst_row_off = (dst_y + row) * dst_stride + dst_x * 4;
            for col in 0..copy_w {
                let s = src_row_off + col * 4;
                let sa = self.pixels[s + 3];
                if sa == 0 {
                    continue;
                }
                let d = dst_row_off + col * 4;
                if sa == 255 {
                    dst_rgba[d] = self.pixels[s];
                    dst_rgba[d + 1] = self.pixels[s + 1];
                    dst_rgba[d + 2] = self.pixels[s + 2];
                    dst_rgba[d + 3] = 255;
                } else {
                    let a = sa as u32;
                    let inv_a = 255 - a;
                    let sr = self.pixels[s] as u32;
                    let sg = self.pixels[s + 1] as u32;
                    let sb = self.pixels[s + 2] as u32;

                    let dr = dst_rgba[d] as u32;
                    let dg = dst_rgba[d + 1] as u32;
                    let db = dst_rgba[d + 2] as u32;
                    let da = dst_rgba[d + 3] as u32;

                    dst_rgba[d] = ((sr * a + dr * inv_a + 127) / 255) as u8;
                    dst_rgba[d + 1] = ((sg * a + dg * inv_a + 127) / 255) as u8;
                    dst_rgba[d + 2] = ((sb * a + db * inv_a + 127) / 255) as u8;
                    dst_rgba[d + 3] = ((a * 255 + da * inv_a + 127) / 255).min(255) as u8;
                }
            }
        }
    }

    #[inline]
    fn clipped_blit_params(
        &self,
        dst_len: usize,
        dst_w: usize,
        dst_h: usize,
        dst_x: usize,
        dst_y: usize,
    ) -> Option<(usize, usize, usize, usize)> {
        if self.w == 0 || self.h == 0 || dst_w == 0 || dst_h == 0 {
            return None;
        }
        let src_stride = self.w.checked_mul(4)?;
        let required_src = src_stride.checked_mul(self.h)?;
        if self.pixels.len() < required_src {
            return None;
        }
        let dst_stride = dst_w.checked_mul(4)?;
        if dst_stride == 0 {
            return None;
        }
        let avail_dst_h = dst_h.min(dst_len / dst_stride);
        if dst_x >= dst_w || dst_y >= avail_dst_h {
            return None;
        }
        let copy_w = self.w.min(dst_w - dst_x);
        let copy_h = self.h.min(avail_dst_h - dst_y);
        if copy_w == 0 || copy_h == 0 {
            return None;
        }
        Some((copy_w, copy_h, src_stride, dst_stride))
    }
}

/// Retained compositor node binding a [`CachedLayer`] to screen coordinates,
/// visibility, and opaque/alpha blending mode.
#[derive(Clone, Debug)]
pub struct RenderNode {
    pub bounds: DamageRect,
    pub opaque: bool,
    pub visible: bool,
    pub layer: CachedLayer,
}

impl RenderNode {
    /// Creates a visible retained node positioned at `bounds`.
    pub fn new(bounds: DamageRect, opaque: bool) -> Self {
        Self {
            bounds,
            opaque,
            visible: true,
            layer: CachedLayer::new(),
        }
    }

    /// Presents this node into `dst_rgba` using `blit_into` if `opaque`, or
    /// `composite_over` otherwise.
    pub fn present_into(&self, dst_rgba: &mut [u8], dst_w: usize, dst_h: usize) {
        if !self.visible || self.bounds.is_empty() {
            return;
        }
        let x = self.bounds.x as usize;
        let y = self.bounds.y as usize;
        if self.opaque {
            self.layer.blit_into(dst_rgba, dst_w, dst_h, x, y);
        } else {
            self.layer.composite_over(dst_rgba, dst_w, dst_h, x, y);
        }
    }
}

// ============================================================================
// 4. Deterministic Layer Cache Key Hashing (`fnv1a_hash`)
// ============================================================================

/// Computes a fast, deterministic 64-bit FNV-1a hash over a slice of `u64`
/// state components for [`CachedLayer`] invalidation keys.
#[inline]
pub fn fnv1a_hash(parts: &[u64]) -> u64 {
    const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
    const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

    let mut hash = FNV_OFFSET_BASIS;
    for &part in parts {
        for byte in part.to_le_bytes() {
            hash ^= byte as u64;
            hash = hash.wrapping_mul(FNV_PRIME);
        }
    }
    hash
}

// ============================================================================
// 5. Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn damage_rect_operations_and_edge_cases() {
        let e = DamageRect::empty();
        assert!(e.is_empty());
        assert_eq!(e.y_range(), None);
        assert_eq!(e.scale_2x(), DamageRect::empty());

        let a = DamageRect::new(10, 20, 30, 40);
        let b = DamageRect::new(25, 10, 50, 15);
        assert!(!a.is_empty());
        assert_eq!(a.union(e), a);
        assert_eq!(e.union(a), a);
        assert_eq!(e.union(e), DamageRect::empty());

        let u = a.union(b);
        assert_eq!(u, DamageRect::new(10, 10, 65, 50));
        assert_eq!(u.y_range(), Some((10, 60)));
        assert_eq!(u.scale_2x(), DamageRect::new(20, 20, 130, 100));

        // Clamping inside, partially outside, and completely outside.
        assert_eq!(u.clamp(50, 45), DamageRect::new(10, 10, 40, 35));
        assert_eq!(
            DamageRect::new(100, 100, 20, 20).clamp(100, 100),
            DamageRect::empty()
        );
        assert_eq!(DamageRect::full(540, 1200).clamp(540, 1200), DamageRect::full(540, 1200));
    }

    #[test]
    fn triple_buffer_damage_tracker_zero_ghosting() {
        let mut tracker = DamageTracker::new(540, 1200, 3);
        assert!(tracker.has_pending_damage());

        // Initial full-screen blit must be delivered to all 3 buffers.
        let full = DamageRect::full(540, 1200);
        assert_eq!(tracker.peek_damage_for_buffer(0), full);
        assert_eq!(tracker.take_damage_for_buffer(0), full);
        assert_eq!(tracker.take_damage_for_buffer(1), full);
        assert_eq!(tracker.take_damage_for_buffer(2), full);
        assert!(!tracker.has_pending_damage());

        // Frame 0: region A changes -> drawn to buffer 0.
        let rect_a = DamageRect::new(10, 20, 40, 50);
        tracker.mark_dirty(rect_a);
        assert_eq!(tracker.take_damage_for_buffer(0), rect_a);
        // Buffers 1 and 2 must STILL have rect_a pending.
        assert_eq!(tracker.peek_damage_for_buffer(1), rect_a);
        assert_eq!(tracker.peek_damage_for_buffer(2), rect_a);

        // Frame 1: region B changes -> drawn to buffer 1 (must receive A U B).
        let rect_b = DamageRect::new(200, 300, 60, 80);
        tracker.mark_dirty(rect_b);
        let ab = rect_a.union(rect_b);
        assert_eq!(tracker.take_damage_for_buffer(1), ab);

        // Frame 2: region C changes -> drawn to buffer 2 (must receive A U B U C).
        let rect_c = DamageRect::new(400, 900, 100, 100);
        tracker.mark_dirty(rect_c);
        let abc = ab.union(rect_c);
        assert_eq!(tracker.take_damage_for_buffer(2), abc);

        // Frame 3 (idle): buffer 0 catches up with B U C.
        let bc = rect_b.union(rect_c);
        assert_eq!(tracker.take_damage_for_buffer(0), bc);

        // Frame 4 (idle): buffer 1 catches up with C.
        assert_eq!(tracker.take_damage_for_buffer(1), rect_c);

        // Frame 5 (idle): buffer 2 is already completely up to date.
        assert_eq!(tracker.take_damage_for_buffer(2), DamageRect::empty());
        assert!(!tracker.has_pending_damage());

        // Resize / mark_full invalidates all buffers again.
        tracker.resize(1080, 2400);
        let new_full = DamageRect::full(1080, 2400);
        assert_eq!(tracker.take_damage_for_buffer(0), new_full);
        assert_eq!(tracker.take_damage_for_buffer(1), new_full);
        assert_eq!(tracker.take_damage_for_buffer(2), new_full);
        assert!(!tracker.has_pending_damage());
    }

    #[test]
    fn cached_layer_capture_blit_composite_and_clamping() {
        // Create a 6x4 source RGBA surface with distinct pixels.
        let src_w = 6usize;
        let src_h = 4usize;
        let mut src = vec![0u8; src_w * src_h * 4];
        for y in 0..src_h {
            for x in 0..src_w {
                let off = (y * src_w + x) * 4;
                src[off] = (x * 40) as u8;
                src[off + 1] = (y * 60) as u8;
                src[off + 2] = 100;
                // Mix of alpha = 0, 128, and 255 to exercise all composite branches.
                src[off + 3] = match (x + y) % 3 {
                    0 => 0,
                    1 => 128,
                    _ => 255,
                };
            }
        }

        let key = fnv1a_hash(&[1, 2, 3, 42]);
        let mut layer = CachedLayer::new();
        assert!(!layer.is_valid(3, 2, key));

        // Capture a 3x2 region starting at (2, 1).
        layer.capture_region(&src, src_w, src_h, 2, 1, 3, 2, key);
        assert!(layer.is_valid(3, 2, key));
        assert!(!layer.is_valid(3, 2, key ^ 1));

        // 1) Opaque blit_into roundtrip into a 5x5 destination at (1, 2).
        let dst_w = 5usize;
        let dst_h = 5usize;
        let mut dst = vec![77u8; dst_w * dst_h * 4];
        layer.blit_into(&mut dst, dst_w, dst_h, 1, 2);

        for row in 0..2 {
            for col in 0..3 {
                let s_off = ((1 + row) * src_w + (2 + col)) * 4;
                let d_off = ((2 + row) * dst_w + (1 + col)) * 4;
                assert_eq!(&dst[d_off..d_off + 4], &src[s_off..s_off + 4]);
            }
        }
        // Unrelated pixel remains untouched.
        assert_eq!(&dst[0..4], &[77, 77, 77, 77]);

        // 2) Alpha-over composite_over into a solid background [10, 20, 30, 255].
        let mut comp = vec![0u8; dst_w * dst_h * 4];
        for px in comp.chunks_exact_mut(4) {
            px.copy_from_slice(&[10, 20, 30, 255]);
        }
        layer.composite_over(&mut comp, dst_w, dst_h, 1, 2);

        for row in 0..2 {
            for col in 0..3 {
                let s_off = ((1 + row) * src_w + (2 + col)) * 4;
                let d_off = ((2 + row) * dst_w + (1 + col)) * 4;
                let sr = src[s_off];
                let sg = src[s_off + 1];
                let sb = src[s_off + 2];
                let sa = src[s_off + 3];
                if sa == 0 {
                    // alpha == 0 must leave destination completely unchanged.
                    assert_eq!(&comp[d_off..d_off + 4], &[10, 20, 30, 255]);
                } else if sa == 255 {
                    assert_eq!(&comp[d_off..d_off + 4], &[sr, sg, sb, 255]);
                } else {
                    let a = sa as u32;
                    let inv = 255 - a;
                    let er = ((sr as u32 * a + 10 * inv + 127) / 255) as u8;
                    let eg = ((sg as u32 * a + 20 * inv + 127) / 255) as u8;
                    let eb = ((sb as u32 * a + 30 * inv + 127) / 255) as u8;
                    assert_eq!(&comp[d_off..d_off + 4], &[er, eg, eb, 255]);
                }
            }
        }

        // 3) Bounds clamping: blitting near right/bottom edge and completely OOB must not panic.
        let mut edge = vec![0u8; dst_w * dst_h * 4];
        layer.blit_into(&mut edge, dst_w, dst_h, 4, 4); // only 1x1 fits
        assert_eq!(&edge[(4 * dst_w + 4) * 4..(4 * dst_w + 4) * 4 + 4], &layer.pixels[0..4]);
        layer.blit_into(&mut edge, dst_w, dst_h, 10, 10); // fully OOB no-op
        layer.composite_over(&mut edge, dst_w, dst_h, 10, 10); // fully OOB no-op

        // 4) Capture clamping when requested rect exceeds source dimensions.
        let mut clamped = CachedLayer::new();
        clamped.capture_region(&src, src_w, src_h, 4, 2, 10, 10, key);
        assert_eq!((clamped.w, clamped.h), (2, 2));
        assert!(clamped.is_valid(2, 2, key));

        // 5) RenderNode presentation (opaque and alpha paths).
        let mut node = RenderNode::new(DamageRect::new(0, 0, 2, 2), true);
        node.layer = clamped;
        let mut canvas = vec![0u8; 4 * 4 * 4];
        node.present_into(&mut canvas, 4, 4);
        assert_eq!(&canvas[0..4], &node.layer.pixels[0..4]);
        node.opaque = false;
        node.present_into(&mut canvas, 4, 4);
    }

    #[test]
    fn fnv1a_hash_is_deterministic_and_sensitive() {
        let h1 = fnv1a_hash(&[100, 200, 300]);
        let h2 = fnv1a_hash(&[100, 200, 300]);
        let h3 = fnv1a_hash(&[100, 200, 301]);
        let h4 = fnv1a_hash(&[300, 200, 100]);
        assert_eq!(h1, h2);
        assert_ne!(h1, h3);
        assert_ne!(h1, h4);
    }
}
