// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Pure-Rust Material 3 Expressive (M3E) rounded polygons, cubic Bezier
//! shape morphing, and rasterization flattening.
//!
//! All built-in shape constructors produce closed, counter-clockwise loops of
//! cubic Bezier segments normalized to `[-1.0, 1.0]` centered at `(0.0, 0.0)`.

use std::f32::consts::{PI, TAU};

/// A 2D point or vector.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Point2 {
    pub x: f32,
    pub y: f32,
}

impl Point2 {
    pub const ZERO: Self = Self { x: 0.0, y: 0.0 };

    pub const fn new(x: f32, y: f32) -> Self {
        Self { x, y }
    }

    pub fn lerp(self, other: Self, t: f32) -> Self {
        Self {
            x: self.x + (other.x - self.x) * t,
            y: self.y + (other.y - self.y) * t,
        }
    }

    pub fn add(self, other: Self) -> Self {
        Self {
            x: self.x + other.x,
            y: self.y + other.y,
        }
    }

    pub fn sub(self, other: Self) -> Self {
        Self {
            x: self.x - other.x,
            y: self.y - other.y,
        }
    }

    pub fn scale(self, s: f32) -> Self {
        Self {
            x: self.x * s,
            y: self.y * s,
        }
    }

    pub fn length(self) -> f32 {
        (self.x * self.x + self.y * self.y).sqrt()
    }

    pub fn distance(self, other: Self) -> f32 {
        self.sub(other).length()
    }

    pub fn dot(self, other: Self) -> f32 {
        self.x * other.x + self.y * other.y
    }
}

/// A cubic Bezier curve segment with endpoints `p0`, `p3` and control points `p1`, `p2`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct CubicSeg {
    pub p0: Point2,
    pub p1: Point2,
    pub p2: Point2,
    pub p3: Point2,
}

impl CubicSeg {
    pub const fn new(p0: Point2, p1: Point2, p2: Point2, p3: Point2) -> Self {
        Self { p0, p1, p2, p3 }
    }

    /// Represents a straight line segment from `p0` to `p3` as a cubic Bezier.
    pub fn line(p0: Point2, p3: Point2) -> Self {
        Self {
            p0,
            p1: p0.lerp(p3, 1.0 / 3.0),
            p2: p0.lerp(p3, 2.0 / 3.0),
            p3,
        }
    }

    /// Evaluates the cubic Bezier at parameter `t` in `[0.0, 1.0]`.
    pub fn eval(&self, t: f32) -> Point2 {
        let u = 1.0 - t;
        let uu = u * u;
        let tt = t * t;
        let w0 = uu * u;
        let w1 = 3.0 * uu * t;
        let w2 = 3.0 * u * tt;
        let w3 = tt * t;
        Point2::new(
            self.p0.x * w0 + self.p1.x * w1 + self.p2.x * w2 + self.p3.x * w3,
            self.p0.y * w0 + self.p1.y * w1 + self.p2.y * w2 + self.p3.y * w3,
        )
    }

    /// Splits the cubic Bezier at parameter `t` using de Casteljau's algorithm.
    pub fn split(&self, t: f32) -> (Self, Self) {
        let q0 = self.p0.lerp(self.p1, t);
        let q1 = self.p1.lerp(self.p2, t);
        let q2 = self.p2.lerp(self.p3, t);
        let r0 = q0.lerp(q1, t);
        let r1 = q1.lerp(q2, t);
        let s = r0.lerp(r1, t);
        (
            Self::new(self.p0, q0, r0, s),
            Self::new(s, r1, q2, self.p3),
        )
    }

    /// Extracts the exact sub-segment on `[t0, t1]` (`0 <= t0 <= t1 <= 1`).
    pub fn sub_segment(&self, t0: f32, t1: f32) -> Self {
        let t0 = t0.clamp(0.0, 1.0);
        let t1 = t1.clamp(t0, 1.0);
        if t0 <= 1e-6 && t1 >= 1.0 - 1e-6 {
            return *self;
        }
        let (_, right) = self.split(t0);
        let denom = 1.0 - t0;
        if denom <= 1e-6 {
            return Self::line(self.p3, self.p3);
        }
        let local_t1 = ((t1 - t0) / denom).clamp(0.0, 1.0);
        let (mid, _) = right.split(local_t1);
        mid
    }

    /// Linearly interpolates all four control points between `self` and `other`.
    pub fn lerp(&self, other: &Self, t: f32) -> Self {
        Self {
            p0: self.p0.lerp(other.p0, t),
            p1: self.p1.lerp(other.p1, t),
            p2: self.p2.lerp(other.p2, t),
            p3: self.p3.lerp(other.p3, t),
        }
    }

    /// Approximates arc length with `steps` uniform parameter subdivisions.
    pub fn approx_length(&self, steps: usize) -> f32 {
        let steps = steps.max(1);
        let mut len = 0.0;
        let mut prev = self.p0;
        for i in 1..=steps {
            let cur = self.eval(i as f32 / steps as f32);
            len += prev.distance(cur);
            prev = cur;
        }
        len
    }
}

/// A closed 2D rounded polygon represented as a continuous loop of cubic Bezier segments.
#[derive(Clone, Debug, PartialEq)]
pub struct RoundedPoly {
    pub cubics: Vec<CubicSeg>,
}

impl RoundedPoly {
    /// Builds a rounded polygon from `(x, y, rounding)` vertices in normalized
    /// `[-1, 1]` or `[0, 1]` space, producing `C^1`-smooth circular-arc cubic
    /// Bezier corners that automatically clamp so adjacent corners never overlap.
    pub fn from_vertices(verts: &[(f32, f32, f32)]) -> Self {
        let n = verts.len();
        if n < 3 {
            return Self { cubics: Vec::new() };
        }

        let pts: Vec<Point2> = verts.iter().map(|&(x, y, _)| Point2::new(x, y)).collect();
        let radii: Vec<f32> = verts.iter().map(|&(_, _, r)| r.max(0.0)).collect();

        // Precompute incoming/outgoing unit vectors, edge lengths, half-angles,
        // and ideal tangent cut distances at every vertex.
        let mut edge_len = vec![0.0f32; n]; // edge i connects pts[i] -> pts[(i+1)%n]
        for i in 0..n {
            edge_len[i] = pts[i].distance(pts[(i + 1) % n]);
        }

        let mut u_prev = vec![Point2::ZERO; n];
        let mut u_next = vec![Point2::ZERO; n];
        let mut half_angle = vec![0.0f32; n];
        let mut cut_in = vec![0.0f32; n];
        let mut cut_out = vec![0.0f32; n];

        for i in 0..n {
            let prev_idx = (i + n - 1) % n;
            let next_idx = (i + 1) % n;
            let l_in = edge_len[prev_idx];
            let l_out = edge_len[i];

            if l_in <= 1e-6 || l_out <= 1e-6 {
                continue;
            }

            let d_in = pts[prev_idx].sub(pts[i]).scale(1.0 / l_in);
            let d_out = pts[next_idx].sub(pts[i]).scale(1.0 / l_out);
            u_prev[i] = d_in;
            u_next[i] = d_out;

            let cos_theta = d_in.dot(d_out).clamp(-1.0, 1.0);
            let theta = cos_theta.acos();
            let alpha = theta * 0.5;
            half_angle[i] = alpha;

            // Only round genuine corners (not collinear 180 deg or degenerate 0 deg).
            let tan_alpha = alpha.tan();
            if radii[i] > 1e-5 && (PI - theta) > 1e-4 && tan_alpha.abs() > 1e-5 {
                let expected_cut = radii[i] / tan_alpha;
                cut_in[i] = expected_cut;
                cut_out[i] = expected_cut;
            }
        }

        // Clamp cuts per edge so cut_out[i] + cut_in[i+1] <= edge_len[i].
        for i in 0..n {
            let next_idx = (i + 1) % n;
            let sum = cut_out[i] + cut_in[next_idx];
            if sum > edge_len[i] && sum > 1e-6 {
                let scale = edge_len[i] / sum;
                cut_out[i] *= scale;
                cut_in[next_idx] *= scale;
            }
        }

        // Emit corner arc cubics and connecting straight edge cubics.
        let mut cubics = Vec::with_capacity(n * 2);
        let mut start_pts = vec![Point2::ZERO; n];
        let mut end_pts = vec![Point2::ZERO; n];

        for i in 0..n {
            start_pts[i] = pts[i].add(u_prev[i].scale(cut_in[i]));
            end_pts[i] = pts[i].add(u_next[i].scale(cut_out[i]));
        }

        for i in 0..n {
            let next_idx = (i + 1) % n;

            // Corner cubic at vertex i.
            if cut_in[i] > 1e-5 && cut_out[i] > 1e-5 {
                let alpha = half_angle[i];
                let phi = PI - 2.0 * alpha; // arc sweep angle
                // Exact circular-arc Bezier handle ratio relative to tangent cut:
                // k = (4/3) * tan(phi / 4) * tan(alpha), strictly in (0, 2/3).
                let k = (4.0 / 3.0) * (phi * 0.25).tan() * alpha.tan();
                let p0 = start_pts[i];
                let p3 = end_pts[i];
                let p1 = p0.sub(u_prev[i].scale(cut_in[i] * k));
                let p2 = p3.sub(u_next[i].scale(cut_out[i] * k));
                cubics.push(CubicSeg::new(p0, p1, p2, p3));
            }

            // Straight edge from end of corner i to start of corner i+1.
            let seg_start = end_pts[i];
            let seg_end = start_pts[next_idx];
            if seg_start.distance(seg_end) > 1e-5 {
                cubics.push(CubicSeg::line(seg_start, seg_end));
            }
        }

        Self { cubics }
    }

    /// Translates and uniformly scales the polygon so it is centered at
    /// `(0.0, 0.0)` and fits tightly inside `[-1.0, 1.0]`.
    pub fn normalized(&self) -> Self {
        if self.cubics.is_empty() {
            return self.clone();
        }
        let mut min_x = f32::INFINITY;
        let mut max_x = f32::NEG_INFINITY;
        let mut min_y = f32::INFINITY;
        let mut max_y = f32::NEG_INFINITY;

        for c in &self.cubics {
            for s in 0..=8 {
                let p = c.eval(s as f32 / 8.0);
                min_x = min_x.min(p.x);
                max_x = max_x.max(p.x);
                min_y = min_y.min(p.y);
                max_y = max_y.max(p.y);
            }
        }

        let cx = (min_x + max_x) * 0.5;
        let cy = (min_y + max_y) * 0.5;
        let half_extent = ((max_x - min_x).max(max_y - min_y)) * 0.5;
        if half_extent <= 1e-6 {
            return self.clone();
        }
        let inv = 1.0 / half_extent;
        let xf = |p: Point2| Point2::new((p.x - cx) * inv, (p.y - cy) * inv);

        let cubics = self
            .cubics
            .iter()
            .map(|c| CubicSeg::new(xf(c.p0), xf(c.p1), xf(c.p2), xf(c.p3)))
            .collect();
        Self { cubics }
    }

    /// Regular convex polygon with `sides` vertices (`>= 3`) and corner `rounding`.
    pub fn regular_polygon(sides: usize, rounding: f32) -> Self {
        let sides = sides.max(3);
        let mut verts = Vec::with_capacity(sides);
        for i in 0..sides {
            let angle = (i as f32) * TAU / (sides as f32);
            verts.push((angle.cos(), angle.sin(), rounding.max(0.0)));
        }
        Self::from_vertices(&verts).normalized()
    }

    /// Star polygon with `points` outer tips (`>= 3`), alternating outer radius `1.0`
    /// and `inner_radius`, and uniform corner `rounding`.
    pub fn star(points: usize, inner_radius: f32, rounding: f32) -> Self {
        let points = points.max(3);
        let inner = inner_radius.clamp(0.05, 0.99);
        let r = rounding.max(0.0);
        let total = points * 2;
        let mut verts = Vec::with_capacity(total);
        for i in 0..total {
            let angle = (i as f32) * TAU / (total as f32);
            let rad = if i % 2 == 0 { 1.0 } else { inner };
            verts.push((angle.cos() * rad, angle.sin() * rad, r));
        }
        Self::from_vertices(&verts).normalized()
    }

    /// Material 3 Expressive 10-point SoftBurst shape.
    pub fn soft_burst() -> Self {
        Self::star(10, 0.72, 0.14)
    }

    /// Material 3 Expressive scalloped Cookie shape with `sides` lobes
    /// (commonly 4, 6, 7, 9, or 12).
    pub fn cookie(sides: usize) -> Self {
        let lobes = sides.max(4);
        let (inner, rounding) = match lobes {
            4 => (0.68, 0.36),
            6 => (0.76, 0.42),
            7 => (0.75, 0.50),
            9 => (0.80, 0.50),
            _ => (0.80, 0.50),
        };
        Self::star(lobes, inner, rounding)
    }

    /// Material 3 Expressive Pill (capsule) shape normalized to `[-1.0, 1.0]`.
    pub fn pill() -> Self {
        // Horizontal capsule: width 2.0, height 1.25, full semicircular endcaps.
        let hw = 1.0;
        let hh = 0.625;
        let verts = [
            (hw, hh, hh),
            (-hw, hh, hh),
            (-hw, -hh, hh),
            (hw, -hh, hh),
        ];
        Self::from_vertices(&verts).normalized()
    }

    /// Material 3 Expressive 4-leaf Clover shape.
    pub fn clover_4_leaf() -> Self {
        // 4 deep pinches alternating with 4 wide, heavily rounded petals.
        let mut verts = Vec::with_capacity(12);
        let pinch_r = 0.58;
        let petal_r = 1.0;
        let petal_spread = 0.28f32; // radians from petal axis
        for i in 0..4 {
            let base = (i as f32) * (PI * 0.5);
            // Pinch between petals
            verts.push((base.cos() * pinch_r, base.sin() * pinch_r, 0.04));
            // Two rounded shoulder vertices forming each clover leaf
            let a1 = base + PI * 0.25 - petal_spread;
            let a2 = base + PI * 0.25 + petal_spread;
            verts.push((a1.cos() * petal_r, a1.sin() * petal_r, 0.55));
            verts.push((a2.cos() * petal_r, a2.sin() * petal_r, 0.55));
        }
        Self::from_vertices(&verts).normalized()
    }

    /// Exact 4-cubic unit circle centered at `(0.0, 0.0)` with radius `1.0`.
    pub fn circle() -> Self {
        // Classic kappa = (4/3) * (sqrt(2) - 1) ~= 0.55228475
        const K: f32 = 0.552_284_8;
        let p0 = Point2::new(1.0, 0.0);
        let p1 = Point2::new(0.0, 1.0);
        let p2 = Point2::new(-1.0, 0.0);
        let p3 = Point2::new(0.0, -1.0);
        Self {
            cubics: vec![
                CubicSeg::new(p0, Point2::new(1.0, K), Point2::new(K, 1.0), p1),
                CubicSeg::new(p1, Point2::new(-K, 1.0), Point2::new(-1.0, K), p2),
                CubicSeg::new(p2, Point2::new(-1.0, -K), Point2::new(-K, -1.0), p3),
                CubicSeg::new(p3, Point2::new(K, -1.0), Point2::new(1.0, -K), p0),
            ],
        }
    }
}

/// Computes normalized cumulative arc-length stations in `[0.0, 1.0]` for a polygon.
fn normalized_arc_stations(poly: &RoundedPoly) -> (Vec<f32>, f32) {
    let n = poly.cubics.len();
    let mut cum = Vec::with_capacity(n + 1);
    cum.push(0.0);
    let mut total = 0.0;
    for c in &poly.cubics {
        total += c.approx_length(12).max(1e-6);
        cum.push(total);
    }
    if total > 1e-6 {
        for v in &mut cum {
            *v /= total;
        }
    }
    if let Some(last) = cum.last_mut() {
        *last = 1.0;
    }
    (cum, total)
}

/// Resamples `poly` by splitting its cubics at the sorted normalized arc-length
/// stations `cuts` (which must start at `0.0`, end at `1.0`, and contain all
/// of `poly`'s own normalized boundary stations).
fn resample_at_cuts(poly: &RoundedPoly, own_stations: &[f32], cuts: &[f32]) -> Vec<CubicSeg> {
    let n = poly.cubics.len();
    let mut out = Vec::with_capacity(cuts.len().saturating_sub(1));
    let mut seg_idx = 0usize;

    for win in cuts.windows(2) {
        let s0 = win[0];
        let s1 = win[1];
        let mid = 0.5 * (s0 + s1);

        while seg_idx + 1 < n && own_stations[seg_idx + 1] < mid {
            seg_idx += 1;
        }

        let seg_start = own_stations[seg_idx];
        let seg_end = own_stations[seg_idx + 1];
        let span = (seg_end - seg_start).max(1e-6);
        let t0 = ((s0 - seg_start) / span).clamp(0.0, 1.0);
        let t1 = ((s1 - seg_start) / span).clamp(t0, 1.0);
        out.push(poly.cubics[seg_idx].sub_segment(t0, t1));
    }

    out
}

/// Smoothly morphs between two [`RoundedPoly`] shapes at `t` in `[0.0, 1.0]`.
///
/// Both polygons are arc-length-matched onto a shared cubic subdivision
/// partition via exact de Casteljau splitting, guaranteeing equal cubic segment
/// counts, exact shape fidelity at `t = 0.0` and `t = 1.0`, and glitch-free
/// interpolation across arbitrary M3E shapes (e.g. the 7-shape `LoadingIndicator`).
pub fn morph_polygons(a: &RoundedPoly, b: &RoundedPoly, t: f32) -> RoundedPoly {
    if a.cubics.is_empty() {
        return b.clone();
    }
    if b.cubics.is_empty() {
        return a.clone();
    }

    let t = t.clamp(0.0, 1.0);
    let (stations_a, _) = normalized_arc_stations(a);
    let (stations_b, _) = normalized_arc_stations(b);

    // Merge and deduplicate normalized arc-length cut stations from both polygons.
    let mut cuts = Vec::with_capacity(stations_a.len() + stations_b.len());
    cuts.extend_from_slice(&stations_a);
    cuts.extend_from_slice(&stations_b);
    cuts.sort_by(|x, y| x.partial_cmp(y).unwrap_or(std::cmp::Ordering::Equal));

    let mut merged: Vec<f32> = Vec::with_capacity(cuts.len());
    for c in cuts {
        let clamped = c.clamp(0.0, 1.0);
        if merged
            .last()
            .map_or(true, |&prev| (clamped - prev) > 1e-4)
        {
            merged.push(clamped);
        }
    }
    if let Some(last) = merged.last_mut() {
        *last = 1.0;
    }

    let cubics_a = resample_at_cuts(a, &stations_a, &merged);
    let cubics_b = resample_at_cuts(b, &stations_b, &merged);

    let cubics = cubics_a
        .iter()
        .zip(cubics_b.iter())
        .map(|(ca, cb)| ca.lerp(cb, t))
        .collect();

    RoundedPoly { cubics }
}

/// Flattens a [`RoundedPoly`] into screen-space polyline vertices centered at
/// `(cx, cy)` with radius `radius_px` for rasterization.
pub fn flatten_cubics(
    poly: &RoundedPoly,
    cx: f32,
    cy: f32,
    radius_px: f32,
    steps_per_cubic: usize,
) -> Vec<Point2> {
    if poly.cubics.is_empty() {
        return Vec::new();
    }
    let steps = steps_per_cubic.max(1);
    let mut pts = Vec::with_capacity(poly.cubics.len() * steps);
    for c in &poly.cubics {
        for s in 0..steps {
            let t = s as f32 / steps as f32;
            let p = c.eval(t);
            pts.push(Point2::new(cx + p.x * radius_px, cy + p.y * radius_px));
        }
    }
    pts
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_closed_loop(poly: &RoundedPoly, tol: f32) {
        assert!(!poly.cubics.is_empty(), "polygon must have cubics");
        let n = poly.cubics.len();
        for i in 0..n {
            let cur = poly.cubics[i];
            let next = poly.cubics[(i + 1) % n];
            let gap = cur.p3.distance(next.p0);
            assert!(
                gap <= tol,
                "discontinuity between cubic {} and {}: gap = {}",
                i,
                (i + 1) % n,
                gap
            );
        }
    }

    #[test]
    fn all_builtin_shapes_are_closed_and_normalized() {
        let shapes = [
            RoundedPoly::circle(),
            RoundedPoly::regular_polygon(3, 0.2),
            RoundedPoly::regular_polygon(4, 0.3),
            RoundedPoly::regular_polygon(6, 0.15),
            RoundedPoly::star(5, 0.5, 0.15),
            RoundedPoly::soft_burst(),
            RoundedPoly::cookie(4),
            RoundedPoly::cookie(7),
            RoundedPoly::cookie(9),
            RoundedPoly::cookie(12),
            RoundedPoly::pill(),
            RoundedPoly::clover_4_leaf(),
        ];

        for shape in &shapes {
            assert_closed_loop(shape, 1e-4);
            for c in &shape.cubics {
                let p = c.eval(0.5);
                assert!(p.x.is_finite() && p.y.is_finite());
                assert!(
                    p.x.abs() <= 1.05 && p.y.abs() <= 1.05,
                    "point {:?} outside normalized [-1, 1] bounds",
                    p
                );
            }
        }
    }

    #[test]
    fn from_vertices_works_in_unit_0_1_and_signed_space() {
        let unit_square = RoundedPoly::from_vertices(&[
            (0.0, 0.0, 0.2),
            (1.0, 0.0, 0.2),
            (1.0, 1.0, 0.2),
            (0.0, 1.0, 0.2),
        ]);
        assert_closed_loop(&unit_square, 1e-4);
        assert!(unit_square.cubics.len() >= 4);

        let signed_tri = RoundedPoly::from_vertices(&[
            (1.0, 0.0, 0.25),
            (-0.5, 0.866, 0.25),
            (-0.5, -0.866, 0.25),
        ]);
        assert_closed_loop(&signed_tri, 1e-4);
    }

    #[test]
    fn morph_polygons_between_dissimilar_shapes_is_smooth_and_closed() {
        let sequence = [
            RoundedPoly::soft_burst(),
            RoundedPoly::cookie(9),
            RoundedPoly::regular_polygon(5, 0.2),
            RoundedPoly::pill(),
            RoundedPoly::clover_4_leaf(),
            RoundedPoly::circle(),
            RoundedPoly::cookie(4),
        ];

        for pair in sequence.windows(2) {
            let a = &pair[0];
            let b = &pair[1];

            let m0 = morph_polygons(a, b, 0.0);
            let m_mid = morph_polygons(a, b, 0.5);
            let m1 = morph_polygons(a, b, 1.0);

            assert_eq!(m0.cubics.len(), m_mid.cubics.len());
            assert_eq!(m_mid.cubics.len(), m1.cubics.len());

            assert_closed_loop(&m0, 1e-3);
            assert_closed_loop(&m_mid, 1e-3);
            assert_closed_loop(&m1, 1e-3);

            // Midpoint cubic endpoints should be the exact average of t=0 and t=1.
            for ((c0, cm), c1) in m0.cubics.iter().zip(&m_mid.cubics).zip(&m1.cubics) {
                let expected = c0.p0.lerp(c1.p0, 0.5);
                assert!(cm.p0.distance(expected) < 1e-4);
            }
        }
    }

    #[test]
    fn flatten_cubics_transforms_to_pixel_space() {
        let circle = RoundedPoly::circle();
        let pts = flatten_cubics(&circle, 100.0, 200.0, 50.0, 8);
        assert_eq!(pts.len(), circle.cubics.len() * 8);

        for p in &pts {
            let r = ((p.x - 100.0).powi(2) + (p.y - 200.0).powi(2)).sqrt();
            assert!(
                (r - 50.0).abs() < 0.05,
                "circle point {:?} has radius {} instead of 50.0",
                p,
                r
            );
        }
    }
}
