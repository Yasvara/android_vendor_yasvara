#!/usr/bin/env python3
"""
POCO F7 (SM8735 / Onyx) 18x39 Capacitive Touchscreen DSP Simulation & Benchmark Lab.

Physics-accurate forward model of the Novatek NT36xxx 18x39 mutual-capacitance matrix:
  - Grid: 18 RX rows (X: 1280 px) x 39 TX cols (Y: 2772 px), ~7.1 mm pitch
  - Native scan rate: 240 Hz (dt = 4.1667 ms)
  - Capacitive Gaussian PSF: sigma = 0.72 nodes
  - Sensor noise: AWGN sigma_n = 12.0 counts

Compares:
  1. Baseline:
       3x3 CoM + standard scalar 1-Euro + linear interp/extrap + naive area palm
  2. SOTA Hybrid:
       3-pt Log-Gaussian + Half-Gaussian Virtual-Node edge + Saddle-depth watershed
       + 2D Isotropic Asymmetric 1-Euro + 3-State Singer KF + Braking-Vertex Prediction
       + Monotone PCHIP + 2x2 Covariance Eigenvalue Palm + Bipolar Fringing Water Gate
"""

from __future__ import annotations

import math
import time
from dataclasses import dataclass
from typing import List, Optional, Tuple

import numpy as np

# =============================================================================
# 1. POCO F7 Hardware & Physics Constants
# =============================================================================
ROWS: int = 18
COLS: int = 39
SCREEN_W: float = 1280.0
SCREEN_H: float = 2772.0
PITCH_X_PX: float = SCREEN_W / ROWS          # 71.1111 px/node
PITCH_Y_PX: float = SCREEN_H / COLS          # 71.0769 px/node
PITCH_MM: float = 7.1                        # ~7.1 mm node pitch
NATIVE_HZ: float = 240.0
DT: float = 1.0 / NATIVE_HZ                  # 4.1667 ms
PSF_SIGMA: float = 0.72                      # nodes
NOISE_SIGMA: float = 12.0                    # counts
FINGER_AMP: float = 800.0                    # typical fingertip peak delta (counts)

RR, CC = np.meshgrid(
    np.arange(ROWS, dtype=np.float64),
    np.arange(COLS, dtype=np.float64),
    indexing="ij",
)


def px_to_node(x_px: float, y_px: float) -> Tuple[float, float]:
    """Convert display pixels (0..1280, 0..2772) to continuous node indices."""
    return (x_px / PITCH_X_PX - 0.5, y_px / PITCH_Y_PX - 0.5)


def node_to_px(r: float, c: float) -> Tuple[float, float]:
    """Convert continuous node indices to display pixels."""
    return ((r + 0.5) * PITCH_X_PX, (c + 0.5) * PITCH_Y_PX)


# =============================================================================
# 2. Physics-Accurate Forward Capacitance Simulator
# =============================================================================
def synth_finger(
    x_px: float,
    y_px: float,
    amp: float = FINGER_AMP,
    sigma_r: float = PSF_SIGMA,
    sigma_c: float = PSF_SIGMA,
    theta_rad: float = 0.0,
) -> np.ndarray:
    """Render an isotropic or rotated elliptical Gaussian touch onto the 18x39 grid."""
    r0, c0 = px_to_node(x_px, y_px)
    dr = RR - r0
    dc = CC - c0
    if theta_rad != 0.0:
        ct = math.cos(theta_rad)
        st = math.sin(theta_rad)
        u = dr * ct + dc * st
        v = -dr * st + dc * ct
    else:
        u = dr
        v = dc
    exponent = -0.5 * ((u / sigma_r) ** 2 + (v / sigma_c) ** 2)
    return amp * np.exp(exponent)


def synth_water_droplet(
    x_px: float,
    y_px: float,
    amp: float = 600.0,
    sigma_core: float = 0.65,
    sigma_moat: float = 1.40,
    moat_ratio: float = 0.55,
) -> np.ndarray:
    """
    Render a floating (ungrounded) water droplet with mutual-cap bipolar fringing.
    Produces a positive central coupling peak surrounded by a negative fringing moat.
    """
    r0, c0 = px_to_node(x_px, y_px)
    d2 = (RR - r0) ** 2 + (CC - c0) ** 2
    core = np.exp(-0.5 * d2 / (sigma_core ** 2))
    moat = np.exp(-0.5 * d2 / (sigma_moat ** 2))
    raw = core - moat_ratio * moat
    peak = max(1e-6, 1.0 - moat_ratio)
    return amp * (raw / peak)


def add_sensor_noise(
    frame: np.ndarray,
    rng: np.random.Generator,
    sigma_n: float = NOISE_SIGMA,
) -> np.ndarray:
    """Add realistic AWGN sensor noise (quantized to integer ADC counts)."""
    return np.rint(frame + rng.normal(0.0, sigma_n, size=frame.shape))


# =============================================================================
# 3. Connected Components & Peak Detection Utilities
# =============================================================================
def connected_components_8(mask: np.ndarray) -> List[List[Tuple[int, int]]]:
    """8-connected component labeling on an 18x39 boolean mask."""
    visited = np.zeros_like(mask, dtype=bool)
    comps: List[List[Tuple[int, int]]] = []
    rows, cols = mask.shape
    for r in range(rows):
        for c in range(cols):
            if mask[r, c] and not visited[r, c]:
                stack = [(r, c)]
                visited[r, c] = True
                comp: List[Tuple[int, int]] = []
                while stack:
                    cr, cc = stack.pop()
                    comp.append((cr, cc))
                    for nr in range(max(0, cr - 1), min(rows, cr + 2)):
                        for nc in range(max(0, cc - 1), min(cols, cc + 2)):
                            if mask[nr, nc] and not visited[nr, nc]:
                                visited[nr, nc] = True
                                stack.append((nr, nc))
                comps.append(comp)
    return comps


def find_local_maxima_8(frame: np.ndarray, threshold: float) -> List[Tuple[int, int]]:
    """Find 8-neighbor local maxima above threshold."""
    peaks: List[Tuple[int, int]] = []
    for r in range(ROWS):
        for c in range(COLS):
            v = frame[r, c]
            if v < threshold:
                continue
            r0, r1 = max(0, r - 1), min(ROWS, r + 2)
            c0, c1 = max(0, c - 1), min(COLS, c + 2)
            patch = frame[r0:r1, c0:c1]
            if v >= np.max(patch):
                prior_max = np.max(np.where(
                    (np.arange(r0, r1)[:, None] < r) |
                    ((np.arange(r0, r1)[:, None] == r) & (np.arange(c0, c1)[None, :] < c)),
                    patch, -1e9,
                ))
                if v > prior_max:
                    peaks.append((r, c))
    peaks.sort(key=lambda rc: frame[rc[0], rc[1]], reverse=True)
    return peaks


# =============================================================================
# 4. Baseline Spatial Algorithms
# =============================================================================
def baseline_com_3x3(frame: np.ndarray, r_p: int, c_p: int) -> Tuple[float, float]:
    """Standard 3x3 Center of Mass around peak (r_p, c_p) clamped to grid bounds."""
    r0, r1 = max(0, r_p - 1), min(ROWS, r_p + 2)
    c0, c1 = max(0, c_p - 1), min(COLS, c_p + 2)
    patch = np.maximum(0.0, frame[r0:r1, c0:c1])
    total = float(np.sum(patch))
    if total <= 1e-9:
        return node_to_px(float(r_p), float(c_p))
    rr = np.arange(r0, r1, dtype=np.float64)[:, None]
    cc = np.arange(c0, c1, dtype=np.float64)[None, :]
    r_est = float(np.sum(patch * rr) / total)
    c_est = float(np.sum(patch * cc) / total)
    return node_to_px(r_est, c_est)


def baseline_detect_single(frame: np.ndarray, threshold: float = 80.0) -> Optional[Tuple[float, float]]:
    """Baseline single-touch detector: global peak + 3x3 CoM."""
    idx = int(np.argmax(frame))
    r_p, c_p = divmod(idx, COLS)
    if frame[r_p, c_p] < threshold:
        return None
    return baseline_com_3x3(frame, r_p, c_p)


def baseline_detect_multi(frame: np.ndarray, threshold: float = 80.0) -> List[Tuple[float, float]]:
    """Baseline multi-touch: raw 8-neighbor local maxima + independent 3x3 CoM."""
    peaks = find_local_maxima_8(frame, threshold)
    return [baseline_com_3x3(frame, r, c) for r, c in peaks]


def baseline_classify_touch(frame: np.ndarray, area_thresh: int = 12, peak_thresh: float = 80.0) -> bool:
    """
    Baseline naive area palm rejection.
    Returns True if accepted as valid finger touch, False if rejected as palm/noise.
    """
    active = frame > 60.0
    if not np.any(active) or float(np.max(frame)) < peak_thresh:
        return False
    comps = connected_components_8(active)
    if not comps:
        return False
    main_comp = max(comps, key=len)
    return len(main_comp) < area_thresh


# =============================================================================
# 5. SOTA Hybrid Spatial Algorithms
# =============================================================================
def _log_gaussian_1d(
    s_prev: float,
    s_curr: float,
    s_next: float,
    floor: float = 1.0,
) -> float:
    """3-point Log-Gaussian sub-node offset delta in [-0.65, +0.65]."""
    y_m = math.log(max(floor, s_prev))
    y_0 = math.log(max(floor, s_curr))
    y_p = math.log(max(floor, s_next))
    denom = 2.0 * (y_m - 2.0 * y_0 + y_p)
    if abs(denom) < 1e-9 or denom >= 0.0:
        tot = max(0.0, s_prev) + max(0.0, s_curr) + max(0.0, s_next)
        if tot <= 1e-9:
            return 0.0
        return (max(0.0, s_next) - max(0.0, s_prev)) / tot
    delta = (y_m - y_p) / denom
    return max(-0.65, min(0.65, delta))


def _half_gaussian_edge_1d(
    vals: np.ndarray,
    is_low_edge: bool,
    sigma: float = PSF_SIGMA,
) -> float:
    """
    Half-Gaussian Virtual-Node edge estimator for a 1D slice anchored at a bezel edge.
    Uses visible interior nodes vals[0], vals[1], vals[2] with known PSF sigma
    to synthesize the virtual off-bezel node S(-1), then applies 3-pt Log-Gaussian.
    """
    s0 = float(vals[0])
    s1 = float(vals[1]) if len(vals) > 1 else 1.0
    s2 = float(vals[2]) if len(vals) > 2 else 0.0

    eps = 1.0
    u_01 = 0.5 + (sigma ** 2) * math.log(max(eps, s1) / max(eps, s0))

    if s2 > 4.0 * NOISE_SIGMA and s0 > 4.0 * NOISE_SIGMA:
        u_02 = 1.0 + 0.5 * (sigma ** 2) * math.log(max(eps, s2) / max(eps, s0))
        w_01 = 1.0 / ((1.0 / s0) ** 2 + (1.0 / s1) ** 2)
        w_02 = 4.0 / ((1.0 / s0) ** 2 + (1.0 / s2) ** 2)
        u_est = (w_01 * u_01 + w_02 * u_02) / (w_01 + w_02)
    else:
        u_est = u_01

    s_virt = max(eps, s0) * math.exp(-(1.0 + 2.0 * u_est) / (2.0 * sigma ** 2))
    delta = _log_gaussian_1d(s_virt, s0, s1, floor=eps)
    u_final = max(-0.55, min(0.65, delta))
    if is_low_edge:
        return u_final
    return (len(vals) - 1) - u_final


def _matched_strip_weights(center: int, lo: int, hi: int, sigma: float = PSF_SIGMA) -> np.ndarray:
    """Gaussian matched-filter weights along the orthogonal axis for optimal SNR."""
    idxs = np.arange(lo, hi, dtype=np.float64)
    w = np.exp(-0.5 * ((idxs - center) / sigma) ** 2)
    return w / np.sum(w)


def sota_log_gaussian_peak(
    frame: np.ndarray,
    r_p: int,
    c_p: int,
    sigma: float = PSF_SIGMA,
) -> Tuple[float, float]:
    """
    SOTA sub-node estimator:
      - Interior: Matched-filter weighted 3-pt Log-Gaussian (exact for separable 2D Gaussian).
      - Bezel edge: Half-Gaussian Virtual-Node edge extrapolation.
    """
    c0, c1 = max(0, c_p - 1), min(COLS, c_p + 2)
    r0, r1 = max(0, r_p - 1), min(ROWS, r_p + 2)
    wc = _matched_strip_weights(c_p, c0, c1, sigma=sigma)
    wr = _matched_strip_weights(r_p, r0, r1, sigma=sigma)

    if r_p == 0:
        row_strip = np.maximum(0.0, frame[0:3, c0:c1]) @ wc
        r_est = _half_gaussian_edge_1d(row_strip, is_low_edge=True, sigma=sigma)
    elif r_p == ROWS - 1:
        row_strip = (np.maximum(0.0, frame[ROWS - 3 : ROWS, c0:c1]) @ wc)[::-1]
        r_est = (ROWS - 1) - _half_gaussian_edge_1d(row_strip, is_low_edge=True, sigma=sigma)
    else:
        row_strip = np.maximum(0.0, frame[r_p - 1 : r_p + 2, c0:c1]) @ wc
        r_est = r_p + _log_gaussian_1d(row_strip[0], row_strip[1], row_strip[2])

    if c_p == 0:
        col_strip = wr @ np.maximum(0.0, frame[r0:r1, 0:3])
        c_est = _half_gaussian_edge_1d(col_strip, is_low_edge=True, sigma=sigma)
    elif c_p == COLS - 1:
        col_strip = (wr @ np.maximum(0.0, frame[r0:r1, COLS - 3 : COLS]))[::-1]
        c_est = (COLS - 1) - _half_gaussian_edge_1d(col_strip, is_low_edge=True, sigma=sigma)
    else:
        col_strip = wr @ np.maximum(0.0, frame[r0:r1, c_p - 1 : c_p + 2])
        c_est = c_p + _log_gaussian_1d(col_strip[0], col_strip[1], col_strip[2])

    return node_to_px(r_est, c_est)


def _domain_covariance(frame: np.ndarray, comp: List[Tuple[int, int]]) -> Tuple[float, float, float, float, float, np.ndarray]:
    """Compute intensity-weighted mean, 2x2 covariance eigenvalues (lam1 >= lam2), and major eigenvector."""
    rs = np.array([p[0] for p in comp], dtype=np.float64)
    cs = np.array([p[1] for p in comp], dtype=np.float64)
    ws = np.array([max(1.0, frame[p[0], p[1]]) for p in comp], dtype=np.float64)
    wsum = float(np.sum(ws))
    mr = float(np.sum(ws * rs) / wsum)
    mc = float(np.sum(ws * cs) / wsum)
    dr = rs - mr
    dc = cs - mc
    srr = float(np.sum(ws * dr * dr) / wsum)
    scc = float(np.sum(ws * dc * dc) / wsum)
    src = float(np.sum(ws * dr * dc) / wsum)

    tr = srr + scc
    disc = math.sqrt(max(0.0, (srr - scc) ** 2 + 4.0 * src * src))
    lam1 = 0.5 * (tr + disc)
    lam2 = 0.5 * max(0.0, tr - disc)

    if abs(src) > 1e-9:
        v = np.array([lam1 - scc, src], dtype=np.float64)
    elif srr >= scc:
        v = np.array([1.0, 0.0], dtype=np.float64)
    else:
        v = np.array([0.0, 1.0], dtype=np.float64)
    norm = float(np.linalg.norm(v))
    if norm > 1e-9:
        v /= norm
    return mr, mc, lam1, lam2, wsum, v


def _laplacian_sharpen(frame: np.ndarray, alpha: float = 0.42) -> np.ndarray:
    """PSF-matched unsharp / negative-Laplacian sharpening to resolve close saddles."""
    padded = np.pad(frame, 1, mode="edge")
    lap = (
        padded[0:-2, 1:-1] + padded[2:, 1:-1] +
        padded[1:-1, 0:-2] + padded[1:-1, 2:] -
        4.0 * frame
    )
    return frame - alpha * lap


def sota_saddle_watershed_detect(
    frame: np.ndarray,
    threshold: float = 80.0,
    sigma: float = PSF_SIGMA,
) -> List[Tuple[float, float]]:
    """
    SOTA Multi-Finger Detection:
      1. Connected-component segmentation above noise floor.
      2. PSF-matched Laplacian sharpening + Saddle-Depth Watershed peak seeding
         (including covariance-elongation split for sub-Rayleigh 1.6-node claw grips).
      3. Iterative cross-finger Gaussian tail subtraction + 3-pt Log-Gaussian refinement.
    """
    active = frame > 55.0
    comps = connected_components_8(active)
    sharp = _laplacian_sharpen(frame, alpha=0.42)
    results: List[Tuple[float, float]] = []

    for comp in comps:
        max_val = max(frame[r, c] for r, c in comp)
        if max_val < threshold:
            continue

        cand_peaks: List[Tuple[int, int]] = []
        for r, c in comp:
            v = sharp[r, c]
            if frame[r, c] < threshold * 0.75:
                continue
            r0, r1 = max(0, r - 1), min(ROWS, r + 2)
            c0, c1 = max(0, c - 1), min(COLS, c + 2)
            if v >= float(np.max(sharp[r0:r1, c0:c1])) - 1e-6:
                cand_peaks.append((r, c))
        cand_peaks.sort(key=lambda rc: sharp[rc[0], rc[1]], reverse=True)

        filtered_peaks: List[Tuple[int, int]] = []
        for p in cand_peaks:
            if all((p[0] - q[0]) ** 2 + (p[1] - q[1]) ** 2 > 1.15 for q in filtered_peaks):
                filtered_peaks.append(p)

        seeds: List[Tuple[float, float]] = []
        if len(filtered_peaks) >= 2:
            p0 = filtered_peaks[0]
            seeds.append((float(p0[0]), float(p0[1])))
            for p in filtered_peaks[1:]:
                nearest = min(seeds, key=lambda s: (p[0] - s[0]) ** 2 + (p[1] - s[1]) ** 2)
                min_saddle = 1e18
                for t in np.linspace(0.2, 0.8, 7):
                    rr_s = max(0, min(ROWS - 1, int(round(nearest[0] + t * (p[0] - nearest[0])))))
                    cc_s = max(0, min(COLS - 1, int(round(nearest[1] + t * (p[1] - nearest[1])))))
                    min_saddle = min(min_saddle, float(sharp[rr_s, cc_s]))
                lower_peak = min(float(sharp[p[0], p[1]]), float(sharp[int(round(nearest[0])), int(round(nearest[1]))]))
                saddle_depth = (lower_peak - min_saddle) / max(1.0, lower_peak)
                if saddle_depth > 0.08:
                    seeds.append((float(p[0]), float(p[1])))
        elif len(filtered_peaks) == 1:
            seeds.append((float(filtered_peaks[0][0]), float(filtered_peaks[0][1])))
        else:
            best_rc = max(comp, key=lambda rc: frame[rc[0], rc[1]])
            seeds.append((float(best_rc[0]), float(best_rc[1])))

        # Sub-Rayleigh elongation split for 1.6-node claw grips where discrete grid merges peaks
        if len(seeds) == 1 and len(comp) >= 6:
            mr, mc, lam1, lam2, _, v_maj = _domain_covariance(frame, comp)
            aspect = math.sqrt(lam1 / max(0.08, lam2))
            if lam1 > 0.78 and aspect > 1.32:
                half_sep = math.sqrt(max(0.15, lam1 - sigma * sigma))
                s1 = (mr - half_sep * v_maj[0], mc - half_sep * v_maj[1])
                s2 = (mr + half_sep * v_maj[0], mc + half_sep * v_maj[1])
                rs_arr = np.array([p[0] for p in comp], dtype=np.float64)
                cs_arr = np.array([p[1] for p in comp], dtype=np.float64)
                vals_arr = np.array([frame[p[0], p[1]] for p in comp], dtype=np.float64)

                g0 = np.exp(-0.5 * ((rs_arr - mr) ** 2 + (cs_arr - mc) ** 2) / (sigma ** 2))
                a0 = float(np.dot(vals_arr, g0) / max(1e-9, np.dot(g0, g0)))
                rss1 = float(np.sum((vals_arr - a0 * g0) ** 2))

                g1 = np.exp(-0.5 * ((rs_arr - s1[0]) ** 2 + (cs_arr - s1[1]) ** 2) / (sigma ** 2))
                g2 = np.exp(-0.5 * ((rs_arr - s2[0]) ** 2 + (cs_arr - s2[1]) ** 2) / (sigma ** 2))
                G = np.column_stack([g1, g2])
                amps, *_ = np.linalg.lstsq(G, vals_arr, rcond=None)
                if amps[0] > threshold * 0.6 and amps[1] > threshold * 0.6:
                    rss2 = float(np.sum((vals_arr - G @ amps) ** 2))
                    if rss2 < 0.45 * rss1:
                        seeds = [s1, s2]

        if len(seeds) == 1:
            rp = max(0, min(ROWS - 1, int(round(seeds[0][0]))))
            cp = max(0, min(COLS - 1, int(round(seeds[0][1]))))
            results.append(sota_log_gaussian_peak(frame, rp, cp, sigma=sigma))
            continue

        # Multi-peak: Iterative cross-finger Gaussian tail subtraction + Log-Gaussian
        est_r = [s[0] for s in seeds]
        est_c = [s[1] for s in seeds]
        est_a = [
            float(frame[max(0, min(ROWS - 1, int(round(s[0])))), max(0, min(COLS - 1, int(round(s[1]))))])
            for s in seeds
        ]

        r_min = max(0, min(p[0] for p in comp) - 1)
        r_max = min(ROWS, max(p[0] for p in comp) + 2)
        c_min = max(0, min(p[1] for p in comp) - 1)
        c_max = min(COLS, max(p[1] for p in comp) + 2)
        rr_sub = RR[r_min:r_max, c_min:c_max]
        cc_sub = CC[r_min:r_max, c_min:c_max]
        sub_frame = frame[r_min:r_max, c_min:c_max]

        for _ in range(6):
            basis = []
            for k in range(len(seeds)):
                gk = np.exp(-0.5 * ((rr_sub - est_r[k]) ** 2 + (cc_sub - est_c[k]) ** 2) / (sigma ** 2))
                basis.append(gk.ravel())
            G_mat = np.column_stack(basis)
            amps, *_ = np.linalg.lstsq(G_mat, sub_frame.ravel(), rcond=None)
            for k in range(len(seeds)):
                est_a[k] = max(threshold * 0.5, float(amps[k]))

            for k in range(len(seeds)):
                resid = sub_frame.copy()
                for j in range(len(seeds)):
                    if j == k:
                        continue
                    gj = est_a[j] * np.exp(-0.5 * ((rr_sub - est_r[j]) ** 2 + (cc_sub - est_c[j]) ** 2) / (sigma ** 2))
                    resid -= gj
                full_resid = np.zeros_like(frame)
                full_resid[r_min:r_max, c_min:c_max] = resid
                rp = max(0, min(ROWS - 1, int(round(est_r[k]))))
                cp = max(0, min(COLS - 1, int(round(est_c[k]))))
                pr0, pr1 = max(r_min, rp - 1), min(r_max, rp + 2)
                pc0, pc1 = max(c_min, cp - 1), min(c_max, cp + 2)
                local_patch = full_resid[pr0:pr1, pc0:pc1]
                li, lj = divmod(int(np.argmax(local_patch)), local_patch.shape[1])
                rp, cp = pr0 + li, pc0 + lj
                x_k, y_k = sota_log_gaussian_peak(full_resid, rp, cp, sigma=sigma)
                rk, ck = px_to_node(x_k, y_k)
                est_r[k] = 0.65 * rk + 0.35 * est_r[k]
                est_c[k] = 0.65 * ck + 0.35 * est_c[k]

        for k in range(len(seeds)):
            results.append(node_to_px(est_r[k], est_c[k]))

    return results


def sota_classify_touch(frame: np.ndarray, peak_thresh: float = 80.0) -> Tuple[bool, str]:
    """
    SOTA Hybrid Gate:
      1. Bipolar Fringing Water Gate (negative moat energy & depth around core)
      2. 2x2 Covariance Eigenvalue Palm Classifier (major sigma & aspect ratio)
    """
    active = frame > 55.0
    if not np.any(active) or float(np.max(frame)) < peak_thresh:
        return False, "noise"

    comps = connected_components_8(active)
    main_comp = max(comps, key=lambda c: sum(frame[r, col] for r, col in c))
    peak_val = max(frame[r, c] for r, c in main_comp)
    if peak_val < peak_thresh:
        return False, "noise"

    # Stage 1: Bipolar Fringing Water Gate
    mr, mc, lam1, lam2, pos_energy, _ = _domain_covariance(frame, main_comp)
    r0 = max(0, int(math.floor(mr)) - 3)
    r1 = min(ROWS, int(math.ceil(mr)) + 4)
    c0 = max(0, int(math.floor(mc)) - 3)
    c1 = min(COLS, int(math.ceil(mc)) + 4)
    roi = frame[r0:r1, c0:c1]

    neg_thresh = -3.0 * NOISE_SIGMA  # -36 counts
    neg_mask = roi < neg_thresh
    neg_count = int(np.sum(neg_mask))
    neg_energy = float(np.sum(-roi[neg_mask])) if neg_count > 0 else 0.0
    min_val = float(np.min(roi))
    bipolar_ratio = neg_energy / max(1.0, pos_energy)

    if (bipolar_ratio > 0.08 and neg_count >= 2) or (min_val < -4.8 * NOISE_SIGMA and neg_count >= 2):
        return False, "water_bipolar"

    # Stage 2: 2x2 Covariance Eigenvalue Palm Classifier
    on_bezel = any(r == 0 or r == ROWS - 1 or c == 0 or c == COLS - 1 for r, c in main_comp)
    maj_sigma = math.sqrt(max(1e-6, lam1))
    min_sigma = math.sqrt(max(1e-6, lam2))
    aspect = maj_sigma / max(0.25, min_sigma)
    node_count = len(main_comp)

    if on_bezel:
        if maj_sigma > 1.22 or (maj_sigma > 1.05 and aspect > 1.55) or node_count >= 16:
            return False, "palm_eigen_edge"
    else:
        if maj_sigma > 1.38 or (maj_sigma > 1.15 and aspect > 1.75) or node_count >= 18:
            return False, "palm_eigen_center"

    return True, "valid_finger"


# =============================================================================
# 6. Temporal Filters, Predictors & Resamplers
# =============================================================================
def _smoothing_alpha(cutoff_hz: float, dt: float) -> float:
    tau = 1.0 / (2.0 * math.pi * max(1e-3, cutoff_hz))
    return 1.0 / (1.0 + tau / dt)


class ScalarOneEuroFilter:
    """Standard 1D One-Euro filter (used independently per axis in Baseline)."""

    def __init__(self, min_cutoff: float = 1.5, beta: float = 0.004, d_cutoff: float = 1.0):
        self.min_cutoff = min_cutoff
        self.beta = beta
        self.d_cutoff = d_cutoff
        self.x_prev: Optional[float] = None
        self.dx_prev: float = 0.0

    def step(self, x: float, dt: float = DT) -> float:
        if self.x_prev is None:
            self.x_prev = x
            self.dx_prev = 0.0
            return x
        dx = (x - self.x_prev) / dt
        a_d = _smoothing_alpha(self.d_cutoff, dt)
        dx_hat = a_d * dx + (1.0 - a_d) * self.dx_prev
        cutoff = self.min_cutoff + self.beta * abs(dx_hat)
        a = _smoothing_alpha(cutoff, dt)
        x_hat = a * x + (1.0 - a) * self.x_prev
        self.x_prev = x_hat
        self.dx_prev = dx_hat
        return x_hat


class BaselineTemporalPipeline:
    """Baseline temporal DSP: independent scalar 1-Euro + naive linear velocity extrapolation."""

    def __init__(self, pred_ms: float = 6.25):
        self.fx = ScalarOneEuroFilter(min_cutoff=1.5, beta=0.004, d_cutoff=1.0)
        self.fy = ScalarOneEuroFilter(min_cutoff=1.5, beta=0.004, d_cutoff=1.0)
        self.pred_s = pred_ms / 1000.0
        self.prev_x: Optional[float] = None
        self.prev_y: Optional[float] = None

    def step(self, x: float, y: float, dt: float = DT) -> Tuple[float, float]:
        xf = self.fx.step(x, dt)
        yf = self.fy.step(y, dt)
        if self.prev_x is None:
            self.prev_x, self.prev_y = xf, yf
            return xf, yf
        vx = (xf - self.prev_x) / dt
        vy = (yf - self.prev_y) / dt
        self.prev_x, self.prev_y = xf, yf
        return xf + vx * self.pred_s, yf + vy * self.pred_s


class IsotropicAsymmetricOneEuro2D:
    """
    2D Isotropic Asymmetric One-Euro Filter:
      - Uses 2D speed magnitude ||v|| for isotropic diagonal phase response.
      - Ultra-low min_cutoff (0.35 Hz) at rest for rock-solid micro-aim stability.
      - Asymmetric cutoff ramp: faster cutoff opening on deceleration/braking so
        the filter snaps to stopping vertices without tail lag.
    """

    def __init__(
        self,
        min_cutoff: float = 0.35,
        beta_accel: float = 0.025,
        beta_decel: float = 0.050,
        d_cutoff: float = 4.0,
    ):
        self.min_cutoff = min_cutoff
        self.beta_accel = beta_accel
        self.beta_decel = beta_decel
        self.d_cutoff = d_cutoff
        self.x_prev: Optional[float] = None
        self.y_prev: Optional[float] = None
        self.vx_hat: float = 0.0
        self.vy_hat: float = 0.0
        self.speed_hat: float = 0.0

    def step(self, x: float, y: float, dt: float = DT) -> Tuple[float, float]:
        if self.x_prev is None:
            self.x_prev, self.y_prev = x, y
            self.vx_hat, self.vy_hat = 0.0, 0.0
            self.speed_hat = 0.0
            return x, y
        vx = (x - self.x_prev) / dt
        vy = (y - self.y_prev) / dt
        a_d = _smoothing_alpha(self.d_cutoff, dt)
        self.vx_hat = a_d * vx + (1.0 - a_d) * self.vx_hat
        self.vy_hat = a_d * vy + (1.0 - a_d) * self.vy_hat
        speed = math.hypot(self.vx_hat, self.vy_hat)

        is_braking = speed < self.speed_hat - 120.0
        beta = self.beta_decel if is_braking else self.beta_accel
        eff_speed = max(0.0, speed - 40.0)
        cutoff = self.min_cutoff + beta * eff_speed
        a = _smoothing_alpha(cutoff, dt)

        x_hat = a * x + (1.0 - a) * self.x_prev
        y_hat = a * y + (1.0 - a) * self.y_prev
        self.x_prev, self.y_prev = x_hat, y_hat
        self.speed_hat = speed
        return x_hat, y_hat


class SingerKalman2D:
    """
    3-State Singer Maneuvering Target Kalman Filter per axis: state = [p, v, a]^T.
    Acceleration follows a 1st-order Gauss-Markov process: da/dt = -a/tau_m + w(t).
    Paired with Instantaneous Braking-Vertex Prediction to eliminate overshoot on
    12 ms hard stops while maintaining strong lookahead latency reduction at 3000 px/s.
    """

    def __init__(
        self,
        tau_m: float = 0.014,
        sigma_a: float = 95000.0,
        meas_std: float = 1.4,
        pred_ms: float = 6.25,
    ):
        self.tau_m = tau_m
        self.sigma_a = sigma_a
        self.meas_var = meas_std ** 2
        self.pred_s = pred_ms / 1000.0
        self.initialized = False
        self.sx = np.zeros(3, dtype=np.float64)
        self.sy = np.zeros(3, dtype=np.float64)
        self.Px = np.diag([4.0, 1e4, 1e6])
        self.Py = np.diag([4.0, 1e4, 1e6])
        self.prev_meas: Optional[Tuple[float, float]] = None
        self.prev_raw_v: Tuple[float, float] = (0.0, 0.0)

    def _singer_matrices(self, dt: float) -> Tuple[np.ndarray, np.ndarray]:
        alpha = 1.0 / self.tau_m
        at = alpha * dt
        e = math.exp(-at)
        F = np.array([
            [1.0, dt, (at - 1.0 + e) / (alpha * alpha)],
            [0.0, 1.0, (1.0 - e) / alpha],
            [0.0, 0.0, e],
        ], dtype=np.float64)
        q_scale = 2.0 * alpha * (self.sigma_a ** 2)
        dt2 = dt * dt
        dt3 = dt2 * dt
        dt4 = dt3 * dt
        dt5 = dt4 * dt
        Q = q_scale * np.array([
            [dt5 / 20.0, dt4 / 8.0, dt3 / 6.0],
            [dt4 / 8.0,  dt3 / 3.0, dt2 / 2.0],
            [dt3 / 6.0,  dt2 / 2.0, dt],
        ], dtype=np.float64)
        return F, Q

    def _kf_update_1d(self, s: np.ndarray, P: np.ndarray, z: float, F: np.ndarray, Q: np.ndarray, R: float) -> Tuple[np.ndarray, np.ndarray]:
        s_pred = F @ s
        P_pred = F @ P @ F.T + Q
        y_innov = z - s_pred[0]
        S_innov = P_pred[0, 0] + R
        K = P_pred[:, 0] / S_innov
        s_new = s_pred + K * y_innov
        P_new = P_pred - np.outer(K, P_pred[0, :])
        return s_new, P_new

    def step(self, x_meas: float, y_meas: float, dt: float = DT) -> Tuple[float, float]:
        if not self.initialized:
            self.sx[:] = [x_meas, 0.0, 0.0]
            self.sy[:] = [y_meas, 0.0, 0.0]
            self.prev_meas = (x_meas, y_meas)
            self.prev_raw_v = (0.0, 0.0)
            self.initialized = True
            return x_meas, y_meas

        # Instantaneous 1-frame velocity & deceleration for 0-lag braking-vertex trigger
        assert self.prev_meas is not None
        vx_raw = (x_meas - self.prev_meas[0]) / dt
        vy_raw = (y_meas - self.prev_meas[1]) / dt
        ax_inst = (vx_raw - self.prev_raw_v[0]) / dt
        ay_inst = (vy_raw - self.prev_raw_v[1]) / dt
        self.prev_meas = (x_meas, y_meas)
        self.prev_raw_v = (vx_raw, vy_raw)

        F, Q = self._singer_matrices(dt)
        pred_x = float((F @ self.sx)[0])
        pred_y = float((F @ self.sy)[0])
        innov = math.hypot(x_meas - pred_x, y_meas - pred_y)
        R_eff = self.meas_var if innov < 5.0 else self.meas_var * 0.20
        Q_eff = Q if innov < 5.0 else Q * 5.0

        self.sx, self.Px = self._kf_update_1d(self.sx, self.Px, x_meas, F, Q_eff, R_eff)
        self.sy, self.Py = self._kf_update_1d(self.sy, self.Py, y_meas, F, Q_eff, R_eff)

        px, vx, ax = float(self.sx[0]), float(self.sx[1]), float(self.sx[2])
        py, vy, ay = float(self.sy[0]), float(self.sy[1]), float(self.sy[2])

        speed = math.hypot(vx, vy)
        if speed < 80.0:
            return px, py

        # --- Instantaneous + Singer Braking-Vertex Prediction ---
        ux, uy = vx / speed, vy / speed
        a_kf_par = ax * ux + ay * uy
        a_inst_par = ax_inst * ux + ay_inst * uy
        # Use the sharper deceleration signal so 12 ms hard stops are caught on frame 1
        a_par = min(a_kf_par, a_inst_par)

        # Also check instantaneous speed drop relative to KF velocity
        v_raw_par = vx_raw * ux + vy_raw * uy
        speed_drop_ratio = (speed - v_raw_par) / max(1.0, speed)

        speed_gain = min(1.0, max(0.0, (speed - 80.0) / 300.0))
        t_eff = self.pred_s * speed_gain

        if a_par < -12000.0 or speed_drop_ratio > 0.12:
            # Active hard braking: compute exact braking vertex t_stop = v / (-a_par)
            a_brake = min(-15000.0, a_par)
            v_eff = max(0.0, min(speed, v_raw_par))
            t_stop = v_eff / (-a_brake)
            t_eff = min(t_eff, 0.50 * t_stop)
            # Collapse lookahead proportionally as braking intensity climbs
            brake_gate = 1.0 / (1.0 + (-a_brake / 35000.0) ** 2)
            t_eff *= brake_gate
            # Anchor at raw measurement when hard-braking so KF lag doesn't push past vertex
            x_base = 0.5 * (px + x_meas)
            y_base = 0.5 * (py + y_meas)
            x_out = x_base + (v_eff * ux) * t_eff + 0.5 * (a_brake * ux) * (t_eff ** 2)
            y_out = y_base + (v_eff * uy) * t_eff + 0.5 * (a_brake * uy) * (t_eff ** 2)
        else:
            x_out = px + vx * t_eff + 0.15 * ax * (t_eff ** 2)
            y_out = py + vy * t_eff + 0.15 * ay * (t_eff ** 2)

        return x_out, y_out


class SotaTemporalPipeline:
    """
    SOTA Hybrid Temporal DSP:
      - Low-speed micro-aim regime: 2D Isotropic Asymmetric 1-Euro (ultra-low jitter)
      - High-speed flick regime: 3-State Singer KF + Braking-Vertex Prediction
      - Gated cleanly on the 2D Isotropic 1-Euro smoothed speed (zero KF noise leakage at rest).
    """

    def __init__(self, pred_ms: float = 6.25):
        self.oe2d = IsotropicAsymmetricOneEuro2D()
        self.kf = SingerKalman2D(pred_ms=pred_ms)

    def step(self, x_raw: float, y_raw: float, dt: float = DT) -> Tuple[float, float]:
        x_oe, y_oe = self.oe2d.step(x_raw, y_raw, dt)
        x_kf, y_kf = self.kf.step(x_raw, y_raw, dt)
        # Gate regime handoff strictly on smoothed 2D speed so stationary noise never wakes KF
        speed_smooth = self.oe2d.speed_hat
        w_kf = min(1.0, max(0.0, (speed_smooth - 120.0) / 300.0))
        return (1.0 - w_kf) * x_oe + w_kf * x_kf, (1.0 - w_kf) * y_oe + w_kf * y_kf


def pchip_interpolate(t_knots: np.ndarray, y_knots: np.ndarray, t_eval: np.ndarray) -> np.ndarray:
    """
    Fritsch-Carlson Monotone Piecewise Cubic Hermite Interpolating Polynomial (PCHIP).
    Guarantees C1 continuity and strict monotonicity (zero spline overshoot at stops/vertices).
    """
    n = len(t_knots)
    h = np.diff(t_knots)
    delta = np.diff(y_knots) / h
    d = np.zeros(n, dtype=np.float64)

    for k in range(1, n - 1):
        if delta[k - 1] * delta[k] > 0.0:
            w1 = 2.0 * h[k] + h[k - 1]
            w2 = h[k] + 2.0 * h[k - 1]
            d[k] = (w1 + w2) / (w1 / delta[k - 1] + w2 / delta[k])
        else:
            d[k] = 0.0

    if n >= 3:
        d0 = ((2.0 * h[0] + h[1]) * delta[0] - h[0] * delta[1]) / (h[0] + h[1])
        if np.sign(d0) != np.sign(delta[0]):
            d0 = 0.0
        elif np.sign(delta[0]) != np.sign(delta[1]) and abs(d0) > abs(3.0 * delta[0]):
            d0 = 3.0 * delta[0]
        d[0] = d0

        dn = ((2.0 * h[-1] + h[-2]) * delta[-1] - h[-1] * delta[-2]) / (h[-1] + h[-2])
        if np.sign(dn) != np.sign(delta[-1]):
            dn = 0.0
        elif np.sign(delta[-1]) != np.sign(delta[-2]) and abs(dn) > abs(3.0 * delta[-1]):
            dn = 3.0 * delta[-1]
        d[-1] = dn
    else:
        d[0] = delta[0]
        d[-1] = delta[0]

    # Fritsch-Carlson monotonicity circle enforcement (alpha^2 + beta^2 <= 9)
    for k in range(n - 1):
        if abs(delta[k]) < 1e-12:
            d[k] = 0.0
            d[k + 1] = 0.0
        else:
            alpha = d[k] / delta[k]
            beta = d[k + 1] / delta[k]
            r2 = alpha * alpha + beta * beta
            if r2 > 9.0:
                tau = 3.0 / math.sqrt(r2)
                d[k] = tau * alpha * delta[k]
                d[k + 1] = tau * beta * delta[k]

    idx = np.clip(np.searchsorted(t_knots, t_eval, side="right") - 1, 0, n - 2)
    hk = h[idx]
    s = (t_eval - t_knots[idx]) / hk
    s2 = s * s
    s3 = s2 * s
    h00 = 2.0 * s3 - 3.0 * s2 + 1.0
    h10 = s3 - 2.0 * s2 + s
    h01 = -2.0 * s3 + 3.0 * s2
    h11 = s3 - s2
    return h00 * y_knots[idx] + h10 * hk * d[idx] + h01 * y_knots[idx + 1] + h11 * hk * d[idx + 1]


# =============================================================================
# 7. Benchmark Scenarios (1 through 6)
# =============================================================================
@dataclass
class BenchRow:
    scenario: str
    metric: str
    baseline: str
    sota: str
    delta: str


def bench_1_bezel_edge(rng: np.random.Generator) -> List[BenchRow]:
    """Scenario 1: Bezel-edge sweep (x = 0..80 px, r = 0..1)."""
    xs_true = np.linspace(0.0, 80.0, 81)
    y_true = SCREEN_H * 0.5
    trials = 15

    base_errs: List[float] = []
    sota_errs: List[float] = []

    for x_t in xs_true:
        clean = synth_finger(x_t, y_true, amp=FINGER_AMP)
        for _ in range(trials):
            frame = add_sensor_noise(clean, rng)
            pb = baseline_detect_single(frame)
            ps = sota_log_gaussian_peak(frame, *divmod(int(np.argmax(frame)), COLS))
            if pb is not None:
                base_errs.append(pb[0] - x_t)
            sota_errs.append(ps[0] - x_t)

    base_arr = np.array(base_errs)
    sota_arr = np.array(sota_errs)

    base_pull = float(np.mean(base_arr))
    sota_pull = float(np.mean(sota_arr))
    base_max = float(np.max(np.abs(base_arr)))
    sota_max = float(np.max(np.abs(sota_arr)))

    pull_red = (1.0 - abs(sota_pull) / max(1e-6, abs(base_pull))) * 100.0
    max_red = (1.0 - sota_max / max(1e-6, base_max)) * 100.0

    return [
        BenchRow("1. Bezel-Edge Sweep (0..80 px)", "Border Inward-Pull (px)", f"{base_pull:+.2f} px", f"{sota_pull:+.2f} px", f"-{pull_red:.1f}%"),
        BenchRow("1. Bezel-Edge Sweep (0..80 px)", "Max Edge Error (px)", f"{base_max:.2f} px", f"{sota_max:.2f} px", f"-{max_red:.1f}%"),
    ]


def bench_2_diagonal_linearity(rng: np.random.Generator) -> List[BenchRow]:
    """Scenario 2: Diagonal line linearity (100,200) -> (1180,2500)."""
    p0 = np.array([100.0, 200.0])
    p1 = np.array([1180.0, 2500.0])
    vec = p1 - p0
    length = float(np.linalg.norm(vec))
    u_vec = vec / length
    n_vec = np.array([-u_vec[1], u_vec[0]])

    n_steps = 300
    ts = np.linspace(0.0, 1.0, n_steps)

    base_devs: List[float] = []
    sota_devs: List[float] = []

    for t in ts:
        pt = p0 + t * vec
        frame = add_sensor_noise(synth_finger(pt[0], pt[1], amp=FINGER_AMP), rng)
        rp, cp = divmod(int(np.argmax(frame)), COLS)
        pb = baseline_com_3x3(frame, rp, cp)
        ps = sota_log_gaussian_peak(frame, rp, cp)

        base_devs.append(float(np.dot(np.array(pb) - p0, n_vec)))
        sota_devs.append(float(np.dot(np.array(ps) - p0, n_vec)))

    base_arr = np.array(base_devs)
    sota_arr = np.array(sota_devs)

    base_rmse = float(np.sqrt(np.mean(base_arr ** 2)))
    sota_rmse = float(np.sqrt(np.mean(sota_arr ** 2)))
    base_max = float(np.max(np.abs(base_arr)))
    sota_max = float(np.max(np.abs(sota_arr)))

    rmse_red = (1.0 - sota_rmse / max(1e-6, base_rmse)) * 100.0
    max_red = (1.0 - sota_max / max(1e-6, base_max)) * 100.0

    return [
        BenchRow("2. Diagonal Linearity", "S-Curve Zigzag RMSE (px)", f"{base_rmse:.2f} px", f"{sota_rmse:.2f} px", f"-{rmse_red:.1f}%"),
        BenchRow("2. Diagonal Linearity", "Max Line Deviation (px)", f"{base_max:.2f} px", f"{sota_max:.2f} px", f"-{max_red:.1f}%"),
    ]


def bench_3_fps_flick_stop(rng: np.random.Generator) -> List[BenchRow]:
    """Scenario 3: FPS flick-stop (3000 px/s swipe stopping to 0 px/s in 12 ms)."""
    v_cruise = 3000.0  # px/s
    t_cruise = 0.080   # 80 ms constant velocity
    t_brake = 0.012    # 12 ms hard deceleration to 0
    t_hold = 0.060     # 60 ms hold at rest
    t_total = t_cruise + t_brake + t_hold
    n_frames = int(round(t_total / DT))
    ts = np.arange(n_frames) * DT

    x_true = np.zeros(n_frames, dtype=np.float64)
    y_true = SCREEN_H * 0.5
    x0 = 250.0
    a_brake = -v_cruise / t_brake  # -250,000 px/s^2
    x_cruise_end = x0 + v_cruise * t_cruise
    x_stop = x_cruise_end + 0.5 * v_cruise * t_brake

    for i, t in enumerate(ts):
        if t <= t_cruise:
            x_true[i] = x0 + v_cruise * t
        elif t <= t_cruise + t_brake:
            tb = t - t_cruise
            x_true[i] = x_cruise_end + v_cruise * tb + 0.5 * a_brake * tb * tb
        else:
            x_true[i] = x_stop

    trials = 30
    base_lat_ms: List[float] = []
    sota_lat_ms: List[float] = []
    base_overshoot: List[float] = []
    sota_overshoot: List[float] = []
    pchip_added_overshoot: List[float] = []

    cruise_mask = (ts >= 0.035) & (ts <= t_cruise - DT)
    stop_mask = ts >= t_cruise

    for _ in range(trials):
        base_tp = BaselineTemporalPipeline(pred_ms=6.25)
        sota_tp = SotaTemporalPipeline(pred_ms=6.25)
        xb_out = np.zeros(n_frames)
        xs_out = np.zeros(n_frames)

        for i in range(n_frames):
            frame = add_sensor_noise(synth_finger(x_true[i], y_true, amp=FINGER_AMP), rng)
            rp, cp = divmod(int(np.argmax(frame)), COLS)
            pb_raw = baseline_com_3x3(frame, rp, cp)
            ps_raw = sota_log_gaussian_peak(frame, rp, cp)

            xb, _ = base_tp.step(pb_raw[0], pb_raw[1], DT)
            xs, _ = sota_tp.step(ps_raw[0], ps_raw[1], DT)
            xb_out[i] = xb
            xs_out[i] = xs

        base_lat_ms.append(float(np.mean((x_true[cruise_mask] - xb_out[cruise_mask]) / v_cruise * 1000.0)))
        sota_lat_ms.append(float(np.mean((x_true[cruise_mask] - xs_out[cruise_mask]) / v_cruise * 1000.0)))

        b_ov = float(max(0.0, np.max(xb_out[stop_mask] - x_stop)))
        s_ov = float(max(0.0, np.max(xs_out[stop_mask] - x_stop)))
        base_overshoot.append(b_ov)
        sota_overshoot.append(s_ov)

        # Verify Monotone PCHIP 480 Hz resampling adds 0.00 px extra overshoot above knot peak
        t_480 = np.linspace(ts[0], ts[-1], n_frames * 2 - 1)
        xs_480 = pchip_interpolate(ts, xs_out, t_480)
        pchip_added_overshoot.append(float(max(0.0, np.max(xs_480) - np.max(xs_out))))

    b_lat = float(np.mean(base_lat_ms))
    s_lat = float(np.mean(sota_lat_ms))
    lat_reduction = b_lat - s_lat

    b_over = float(np.mean(base_overshoot))
    s_over = float(np.mean(sota_overshoot))
    p_add = float(np.mean(pchip_added_overshoot))
    over_red = (1.0 - s_over / max(1e-6, b_over)) * 100.0

    return [
        BenchRow(
            "3. FPS Flick-Stop (3000 px/s -> 0 in 12 ms)",
            "Effective Latency (ms)",
            f"{b_lat:+.2f} ms",
            f"{s_lat:+.2f} ms",
            f"-{lat_reduction:.2f} ms saved",
        ),
        BenchRow(
            "3. FPS Flick-Stop (3000 px/s -> 0 in 12 ms)",
            "Flick-Stop Overshoot (px)",
            f"{b_over:.2f} px",
            f"{s_over:.2f} px (PCHIP +{p_add:.2f})",
            f"-{over_red:.1f}%",
        ),
    ]


def bench_4_micro_aim_jitter(rng: np.random.Generator) -> List[BenchRow]:
    """Scenario 4: Stationary micro-aim jitter (finger held still with sensor noise)."""
    phases = [
        (640.0, 1386.0),
        (658.0, 1404.0),
        (675.0, 1421.0),
        (622.0, 1368.0),
        (692.0, 1395.0),
    ]
    n_frames = 240
    settle = 30

    base_rms_list: List[float] = []
    sota_rms_list: List[float] = []

    for x_t, y_t in phases:
        clean = synth_finger(x_t, y_t, amp=FINGER_AMP)
        base_tp = BaselineTemporalPipeline(pred_ms=6.25)
        sota_tp = SotaTemporalPipeline(pred_ms=6.25)
        b_pts = np.zeros((n_frames, 2))
        s_pts = np.zeros((n_frames, 2))

        for i in range(n_frames):
            frame = add_sensor_noise(clean, rng)
            rp, cp = divmod(int(np.argmax(frame)), COLS)
            pb = baseline_com_3x3(frame, rp, cp)
            ps = sota_log_gaussian_peak(frame, rp, cp)
            b_pts[i] = base_tp.step(pb[0], pb[1], DT)
            s_pts[i] = sota_tp.step(ps[0], ps[1], DT)

        b_ss = b_pts[settle:]
        s_ss = s_pts[settle:]
        b_rms = float(np.sqrt(np.mean(np.sum((b_ss - np.mean(b_ss, axis=0)) ** 2, axis=1))))
        s_rms = float(np.sqrt(np.mean(np.sum((s_ss - np.mean(s_ss, axis=0)) ** 2, axis=1))))
        base_rms_list.append(b_rms)
        sota_rms_list.append(s_rms)

    b_rms_avg = float(np.mean(base_rms_list))
    s_rms_avg = float(np.mean(sota_rms_list))
    red = (1.0 - s_rms_avg / max(1e-6, b_rms_avg)) * 100.0

    return [
        BenchRow("4. Stationary Micro-Aim", "RMS Jitter (px)", f"{b_rms_avg:.3f} px", f"{s_rms_avg:.3f} px", f"-{red:.1f}%"),
    ]


def bench_5_claw_grip_2finger(rng: np.random.Generator) -> List[BenchRow]:
    """Scenario 5: 2-finger gaming claw grip (11.5 mm = 1.6 nodes apart)."""
    sep_nodes = 1.6
    n_trials = 100
    angles = np.linspace(0.0, math.pi, n_trials, endpoint=False)

    base_splits = 0
    sota_splits = 0
    base_pulls: List[float] = []
    sota_pulls: List[float] = []

    for ang in angles:
        cx = float(rng.uniform(350.0, 930.0))
        cy = float(rng.uniform(600.0, 2100.0))
        dx_node = 0.5 * sep_nodes * math.cos(ang)
        dy_node = 0.5 * sep_nodes * math.sin(ang)

        p1_true = np.array([cx - dx_node * PITCH_X_PX, cy - dy_node * PITCH_Y_PX])
        p2_true = np.array([cx + dx_node * PITCH_X_PX, cy + dy_node * PITCH_Y_PX])
        axis_12 = p2_true - p1_true
        axis_u = axis_12 / float(np.linalg.norm(axis_12))

        clean = (
            synth_finger(p1_true[0], p1_true[1], amp=FINGER_AMP) +
            synth_finger(p2_true[0], p2_true[1], amp=FINGER_AMP)
        )
        frame = add_sensor_noise(clean, rng)

        def eval_dets(dets: List[Tuple[float, float]]) -> Tuple[bool, Optional[float]]:
            if len(dets) != 2:
                return False, None
            d0 = np.array(dets[0])
            d1 = np.array(dets[1])
            c_dir = float(np.linalg.norm(d0 - p1_true) + np.linalg.norm(d1 - p2_true))
            c_swp = float(np.linalg.norm(d1 - p1_true) + np.linalg.norm(d0 - p2_true))
            if c_swp < c_dir:
                d0, d1 = d1, d0
            err1 = float(np.linalg.norm(d0 - p1_true))
            err2 = float(np.linalg.norm(d1 - p2_true))
            if err1 > 0.75 * PITCH_X_PX or err2 > 0.75 * PITCH_X_PX:
                return False, None
            pull1 = float(np.dot(d0 - p1_true, axis_u))
            pull2 = float(np.dot(d1 - p2_true, -axis_u))
            return True, 0.5 * (pull1 + pull2)

        ok_b, pull_b = eval_dets(baseline_detect_multi(frame))
        if ok_b and pull_b is not None:
            base_splits += 1
            base_pulls.append(pull_b)

        ok_s, pull_s = eval_dets(sota_saddle_watershed_detect(frame))
        if ok_s and pull_s is not None:
            sota_splits += 1
            sota_pulls.append(pull_s)

    base_rate = 100.0 * base_splits / n_trials
    sota_rate = 100.0 * sota_splits / n_trials
    base_pull_avg = float(np.mean(base_pulls)) if base_pulls else float("nan")
    sota_pull_avg = float(np.mean(sota_pulls)) if sota_pulls else float("nan")

    if math.isnan(base_pull_avg):
        base_pull_str = "N/A (0 splits)"
        pull_delta = "Resolved"
    else:
        base_pull_str = f"{base_pull_avg:+.2f} px"
        pull_red = (1.0 - abs(sota_pull_avg) / max(1e-6, abs(base_pull_avg))) * 100.0
        pull_delta = f"-{pull_red:.1f}%"

    return [
        BenchRow("5. 2-Finger Claw Grip (1.6 nodes)", "Split Success Rate (%)", f"{base_rate:.1f}%", f"{sota_rate:.1f}%", f"+{sota_rate - base_rate:.1f} pp"),
        BenchRow("5. 2-Finger Claw Grip (1.6 nodes)", "Cross-Finger Pull Error (px)", base_pull_str, f"{sota_pull_avg:+.2f} px", pull_delta),
    ]


def bench_6_palm_water_gate(rng: np.random.Generator) -> List[BenchRow]:
    """Scenario 6: Edge thumb tap vs angled edge palm grip vs floating water droplet."""
    n_per_class = 100

    # Class A: Edge thumb tap (TRUE POSITIVE — MUST ACCEPT)
    base_tp = 0
    sota_tp = 0
    for _ in range(n_per_class):
        x_t = float(rng.uniform(18.0, 75.0))
        y_t = float(rng.uniform(400.0, 2350.0))
        sr = float(rng.uniform(0.68, 0.86))
        sc = float(rng.uniform(0.72, 0.96))
        ang = float(rng.uniform(-0.35, 0.35))
        amp = float(rng.uniform(680.0, 950.0))
        frame = add_sensor_noise(synth_finger(x_t, y_t, amp=amp, sigma_r=sr, sigma_c=sc, theta_rad=ang), rng)
        if baseline_classify_touch(frame):
            base_tp += 1
        acc, _ = sota_classify_touch(frame)
        if acc:
            sota_tp += 1

    # Class B: Angled edge palm grip (NEGATIVE — MUST REJECT)
    base_palm_rej = 0
    sota_palm_rej = 0
    for _ in range(n_per_class):
        # Clipped along bezel so naive area often drops below 12 nodes, but covariance is elongated
        x_t = float(rng.uniform(-35.0, 35.0))
        y_t = float(rng.uniform(450.0, 2300.0))
        s_maj = float(rng.uniform(1.60, 2.45))
        s_min = float(rng.uniform(0.75, 1.08))
        ang = float(rng.uniform(-0.52, 0.52))
        amp = float(rng.uniform(480.0, 820.0))
        frame = add_sensor_noise(synth_finger(x_t, y_t, amp=amp, sigma_r=s_min, sigma_c=s_maj, theta_rad=ang), rng)
        if not baseline_classify_touch(frame):
            base_palm_rej += 1
        acc, _ = sota_classify_touch(frame)
        if not acc:
            sota_palm_rej += 1

    # Class C: Floating water droplet (NEGATIVE — MUST REJECT)
    base_water_rej = 0
    sota_water_rej = 0
    for _ in range(n_per_class):
        x_t = float(rng.uniform(120.0, 1160.0))
        y_t = float(rng.uniform(250.0, 2500.0))
        amp = float(rng.uniform(360.0, 680.0))
        s_core = float(rng.uniform(0.58, 0.78))
        s_moat = float(rng.uniform(1.25, 1.60))
        moat_r = float(rng.uniform(0.45, 0.65))
        frame = add_sensor_noise(synth_water_droplet(x_t, y_t, amp=amp, sigma_core=s_core, sigma_moat=s_moat, moat_ratio=moat_r), rng)
        if not baseline_classify_touch(frame):
            base_water_rej += 1
        acc, _ = sota_classify_touch(frame)
        if not acc:
            sota_water_rej += 1

    base_tpr = 100.0 * base_tp / n_per_class
    sota_tpr = 100.0 * sota_tp / n_per_class

    base_palm_r = 100.0 * base_palm_rej / n_per_class
    sota_palm_r = 100.0 * sota_palm_rej / n_per_class

    base_water_r = 100.0 * base_water_rej / n_per_class
    sota_water_r = 100.0 * sota_water_rej / n_per_class

    base_fprr = 100.0 * (base_palm_rej + base_water_rej) / (2 * n_per_class)
    sota_fprr = 100.0 * (sota_palm_rej + sota_water_rej) / (2 * n_per_class)

    return [
        BenchRow("6. Edge Thumb / Palm / Water", "True-Positive Rate (Edge Thumb)", f"{base_tpr:.1f}%", f"{sota_tpr:.1f}%", f"{sota_tpr - base_tpr:+.1f} pp"),
        BenchRow("6. Edge Thumb / Palm / Water", "FP Rejection: Angled Edge Palm", f"{base_palm_r:.1f}%", f"{sota_palm_r:.1f}%", f"+{sota_palm_r - base_palm_r:.1f} pp"),
        BenchRow("6. Edge Thumb / Palm / Water", "FP Rejection: Water Droplet", f"{base_water_r:.1f}%", f"{sota_water_r:.1f}%", f"+{sota_water_r - base_water_r:.1f} pp"),
        BenchRow("6. Edge Thumb / Palm / Water", "Combined FP Rejection Rate", f"{base_fprr:.1f}%", f"{sota_fprr:.1f}%", f"+{sota_fprr - base_fprr:.1f} pp"),
    ]


# =============================================================================
# 8. Runner & Markdown Table Formatter
# =============================================================================
def main() -> None:
    t0 = time.perf_counter()
    rng = np.random.default_rng(42)

    print("POCO F7 (18x39, 1280x2772 px, 240 Hz, PSF sigma=0.72, noise sigma=12) DSP Benchmark Lab")
    print("=" * 96)

    rows: List[BenchRow] = []
    rows.extend(bench_1_bezel_edge(rng))
    rows.extend(bench_2_diagonal_linearity(rng))
    rows.extend(bench_3_fps_flick_stop(rng))
    rows.extend(bench_4_micro_aim_jitter(rng))
    rows.extend(bench_5_claw_grip_2finger(rng))
    rows.extend(bench_6_palm_water_gate(rng))

    elapsed = time.perf_counter() - t0

    print("| Scenario | Metric | Baseline | SOTA Hybrid | Improvement |")
    print("| :--- | :--- | ---: | ---: | ---: |")
    for r in rows:
        print(f"| {r.scenario} | {r.metric} | {r.baseline} | {r.sota} | {r.delta} |")
    print(f"\nCompleted 6 scenarios in {elapsed:.2f} s.")


if __name__ == "__main__":
    main()
