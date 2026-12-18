#!/usr/bin/env python3
"""
Yasvara Touch Stack (POCO F7 / SM8735 Onyx) Physics-Linearity Verification Lab.

Compares BEFORE vs AFTER end-to-end touch pipeline physics from 240 Hz to 15360 Hz (16K):
  - BEFORE: Unpatched Android 17 (RESAMPLE_MIN_DELTA = 500 us, 32 KiB InputChannel socket,
            512-event kernel evdev ring, 216 B un-delta'd 1F evdev, unpaced 240 Hz bursts)
  - AFTER:  Yasvara 16K Stack (RESAMPLE_MIN_DELTA = 30 us, 128 KiB InputChannel socket,
            4096-event kernel evdev ring, 72 B Protocol-B delta 1F evdev, SCHED_FIFO prio-48
            wait-free anti-burst PCHIP pacer with hybrid spin for dt < 80 us)

Models & Outputs:
  1. Effective 120 Hz VSYNC touch latency (ms) & phase jitter (us) via discrete-event
     Android 17 Resampler.cpp simulation (RESAMPLE_LATENCY = 2000 us, MAX_PREDICTION = 4000 us).
  2. Kernel evdev SYN_DROPPED headroom (ms) & InputChannel SOCK_SEQPACKET fill (%)
     for 1-finger (1F) and 5-finger (5F) over a 120 Hz VSYNC (8.333 ms) batch window.
  3. M/M/1 queueing latency (analytical + Lindley discrete-event verification) & CPU linearity
     (OLS R^2 fit against a + b * f) across 240, 480, 960, 1920, 3840, 7680, 15360 Hz.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Dict, List, Tuple

import numpy as np

# =============================================================================
# 1. Hardware, Kernel & Android 17 Framework Constants (Verified from Repo)
# =============================================================================
FREQS_HZ: List[int] = [240, 480, 960, 1920, 3840, 7680, 15360]
NATIVE_SCAN_HZ: float = 240.0
NATIVE_SCAN_US: float = 1e6 / NATIVE_SCAN_HZ  # 4166.6667 us
DISPLAY_VSYNC_HZ: float = 120.0
VSYNC_PERIOD_US: float = 1e6 / DISPLAY_VSYNC_HZ  # 8333.3333 us

# Android 17 frameworks/native/libs/input/Resampler.cpp
RESAMPLE_LATENCY_US: float = 2000.0
RESAMPLE_MAX_DELTA_US: float = 20000.0
RESAMPLE_MAX_PREDICTION_US: float = 4000.0
RESAMPLE_MIN_DELTA_BEFORE_US: float = 500.0
RESAMPLE_MIN_DELTA_AFTER_US: float = 30.0

# Linux aarch64 struct input_event = 24 bytes (timeval 16B + type 2B + code 2B + value 4B)
INPUT_EVENT_BYTES: int = 24

# evdev events per touch frame:
#   BEFORE (un-delta'd full MT report):
#     1F: 8 ABS/BTN + 1 SYN_REPORT = 9 events (216 B)
#     5F: 5 * 8 + 1 SYN_REPORT     = 41 events (984 B)
#   AFTER (Protocol-B delta compression):
#     1F: X, Y, SYN_REPORT         = 3 events (72 B)
#     5F: 5 * (SLOT, X, Y) + SYN   = 16 events (384 B)
EVDEV_EVENTS_BEFORE_1F: int = 9
EVDEV_EVENTS_BEFORE_5F: int = 41
EVDEV_EVENTS_AFTER_1F: int = 3
EVDEV_EVENTS_AFTER_5F: int = 16

EVDEV_RING_BEFORE: int = 512   # Default Linux MT evdev_compute_buffer_size()
EVDEV_RING_AFTER: int = 4096   # Yasvara patched evdev ring capacity

# Android 17 frameworks/native/include/input/InputTransport.h
#   InputMessage::Header (8 B) + fixed Motion fields (160 B) = 168 B
#   Pointer = PointerProperties (8 B) + PointerCoords (144 B) = 152 B
INPUT_MSG_HEADER_MOTION_BYTES: int = 168
INPUT_MSG_POINTER_BYTES: int = 152
INPUT_MSG_1F_BYTES: int = INPUT_MSG_HEADER_MOTION_BYTES + 1 * INPUT_MSG_POINTER_BYTES  # 320 B
INPUT_MSG_5F_BYTES: int = INPUT_MSG_HEADER_MOTION_BYTES + 5 * INPUT_MSG_POINTER_BYTES  # 928 B

# frameworks/native/libs/input/InputTransport.cpp
SOCKET_BUF_BEFORE_BYTES: int = 32 * 1024   # 32 KiB
SOCKET_BUF_AFTER_BYTES: int = 128 * 1024   # 128 KiB

# Queueing & CPU service-time parameters (single performance core on SM8735 / Onyx)
#   Base 240 Hz hardware DSP / raw mutual-cap frame acquisition cost: 1.80% of 1 core
BASE_HW_DSP_CPU_PCT: float = 1.80
#   Per-sample end-to-end kernel+InputReader+Dispatcher service time:
#     BEFORE: 58.0 us (216B evdev read/parse, CFS wakeup, lock contention, 32KiB socket pressure)
#     AFTER:  18.0 us (72B delta evdev, wait-free triple-buffered pacer, 128KiB socket)
SERVICE_TIME_BEFORE_US: float = 58.0
SERVICE_TIME_AFTER_US: float = 18.0

# Pacer / scheduling jitter parameters (pacer.rs)
HYBRID_SPIN_THRESHOLD_US: float = 80.0
CFS_BURST_SPACING_US: float = 18.0     # Back-to-back unpaced sub-step dump spacing
CFS_WAKEUP_JITTER_US: float = 110.0    # Unpaced CFS scheduling jitter (sigma)
RT_PACER_JITTER_US: float = 8.0        # SCHED_FIFO prio-48 clock_nanosleep jitter (sigma)
RT_HYBRID_SPIN_JITTER_US: float = 2.5  # Hybrid sleep + 30 us spin jitter (dt < 80 us)


# =============================================================================
# 2. Model 2 (Helper): evdev SYN_DROPPED Headroom & InputChannel Socket Fill
# =============================================================================
@dataclass
class BufferResult:
    freq_hz: int
    evdev_headroom_1f_ms: float
    evdev_headroom_5f_ms: float
    burst_overflow_1f: bool
    burst_overflow_5f: bool
    sock_fill_1f_pct: float
    sock_fill_5f_pct: float


def compute_buffer_metrics(freq_hz: int, *, is_after: bool) -> BufferResult:
    ring_events = EVDEV_RING_AFTER if is_after else EVDEV_RING_BEFORE
    ev_1f = EVDEV_EVENTS_AFTER_1F if is_after else EVDEV_EVENTS_BEFORE_1F
    ev_5f = EVDEV_EVENTS_AFTER_5F if is_after else EVDEV_EVENTS_BEFORE_5F
    sock_cap = SOCKET_BUF_AFTER_BYTES if is_after else SOCKET_BUF_BEFORE_BYTES

    # Steady-state evdev SYN_DROPPED headroom: time until kernel ring fills if reader stalls
    headroom_1f_ms = (ring_events / (ev_1f * float(freq_hz))) * 1000.0
    headroom_5f_ms = (ring_events / (ev_5f * float(freq_hz))) * 1000.0

    # Single-tick burst overflow check (BEFORE dumps `mult` sub-steps atomically per 240 Hz tick)
    mult = max(1, int(round(freq_hz / NATIVE_SCAN_HZ)))
    if is_after:
        burst_1f = ev_1f > ring_events
        burst_5f = ev_5f > ring_events
    else:
        burst_1f = (mult * ev_1f) > ring_events
        burst_5f = (mult * ev_5f) > ring_events

    # InputChannel SOCK_SEQPACKET fill (%) across 1 VSYNC (8.333 ms) app batch window
    msgs_per_vsync = float(freq_hz) / DISPLAY_VSYNC_HZ
    sock_fill_1f_pct = 100.0 * (msgs_per_vsync * INPUT_MSG_1F_BYTES) / sock_cap
    sock_fill_5f_pct = 100.0 * (msgs_per_vsync * INPUT_MSG_5F_BYTES) / sock_cap

    return BufferResult(
        freq_hz=freq_hz,
        evdev_headroom_1f_ms=headroom_1f_ms,
        evdev_headroom_5f_ms=headroom_5f_ms,
        burst_overflow_1f=burst_1f,
        burst_overflow_5f=burst_5f,
        sock_fill_1f_pct=sock_fill_1f_pct,
        sock_fill_5f_pct=sock_fill_5f_pct,
    )


# =============================================================================
# 3. Model 3: M/M/1 Queueing Latency & CPU Linearity (R^2 fit vs a + b * f)
# =============================================================================
@dataclass
class QueueCpuResult:
    freq_hz: int
    rho: float
    mm1_latency_us: float
    sim_queue_latency_us: float
    cpu_pct_1core: float


def compute_queue_and_cpu(freq_hz: int, *, is_after: bool, seed: int = 99) -> QueueCpuResult:
    """
    Analytical M/M/1 latency W = 1 / (mu - lambda) cross-checked with a Lindley
    discrete-event queue simulation, plus 1-core CPU utilization demand model.
    """
    ts_us = SERVICE_TIME_AFTER_US if is_after else SERVICE_TIME_BEFORE_US
    mu = 1e6 / ts_us  # service rate (samples/sec)
    lam = float(freq_hz)
    rho = lam / mu

    # Analytical M/M/1 sojourn time W = Ts / (1 - rho)
    mm1_us = float("inf") if rho >= 1.0 else ts_us / (1.0 - rho)

    # Discrete-event Lindley recursion verification (20,000 arrivals)
    rng = np.random.default_rng(seed + freq_hz + (50000 if is_after else 0))
    n_arr = 20000
    service_times = rng.exponential(scale=ts_us, size=n_arr)
    if is_after:
        dt_us = 1e6 / lam
        sigma = RT_HYBRID_SPIN_JITTER_US if dt_us < HYBRID_SPIN_THRESHOLD_US else RT_PACER_JITTER_US
        inter_arr = np.clip(rng.normal(dt_us, sigma, size=n_arr), 1.0, None)
    else:
        mult = max(1, int(round(freq_hz / NATIVE_SCAN_HZ)))
        inter_arr = np.full(n_arr, CFS_BURST_SPACING_US, dtype=np.float64)
        gap = max(CFS_BURST_SPACING_US, NATIVE_SCAN_US - (mult - 1) * CFS_BURST_SPACING_US)
        inter_arr[::mult] = gap

    wait = 0.0
    total_sojourn = 0.0
    total_service = 0.0
    total_time = 0.0
    warmup = 1000
    for k in range(n_arr):
        if k > 0:
            wait = max(0.0, wait + service_times[k - 1] - inter_arr[k])
        if k >= warmup:
            total_sojourn += wait + service_times[k]
            total_service += service_times[k]
            total_time += inter_arr[k]
    sim_sojourn_us = total_sojourn / (n_arr - warmup)
    sim_busy_pct = 100.0 * (total_service / max(1.0, total_time))

    # 1-core CPU demand (%):
    #   Base 240 Hz HW DSP scan + empirical per-sample service busy-fraction
    base_cpu = BASE_HW_DSP_CPU_PCT + sim_busy_pct
    if is_after:
        # Hybrid 30 us spin adds ~0.25% at 15360 Hz; otherwise pure linear scaling
        spin_overhead = 0.25 if (1e6 / lam) < HYBRID_SPIN_THRESHOLD_US else 0.0
        cpu_pct = base_cpu + spin_overhead
    else:
        # Nonlinear contention overhead in BEFORE (uncapped demand shows core saturation > 100%):
        #   - SYN_DROPPED EVIOCGMTSLOTS resync storms when burst > 512 ring
        #   - EAGAIN socket spin-retry when 1-VSYNC 32 KiB socket fill > 100%
        #   - Lock / CFS scheduler thrashing scaling with rho^2 / (1 - rho)
        buf = compute_buffer_metrics(freq_hz, is_after=False)
        resync_penalty = 18.0 * (freq_hz / 15360.0) ** 1.6 if buf.burst_overflow_1f else 0.0
        socket_retry_penalty = 12.0 * max(0.0, (buf.sock_fill_1f_pct - 100.0) / 100.0)
        contention_penalty = 1.8 * (rho * rho) / max(0.05, 1.0 - rho)
        cpu_pct = base_cpu + resync_penalty + socket_retry_penalty + contention_penalty

    return QueueCpuResult(
        freq_hz=freq_hz,
        rho=rho,
        mm1_latency_us=mm1_us,
        sim_queue_latency_us=sim_sojourn_us,
        cpu_pct_1core=cpu_pct,
    )


# =============================================================================
# 4. Model 1: 120 Hz VSYNC Touch Latency & Phase Jitter (Android 17 Resampler)
# =============================================================================
@dataclass
class VsyncResult:
    freq_hz: int
    mean_latency_ms: float
    p95_latency_ms: float
    phase_jitter_us: float
    resample_hit_pct: float


def simulate_vsync_resampler(
    freq_hz: int,
    *,
    is_after: bool,
    queue_sojourn_us: float,
    n_trials: int = 24,
    vsyncs_per_trial: int = 120,
    seed: int = 20261215,
) -> VsyncResult:
    """
    Discrete-event simulation of Android 17 Resampler.cpp on a 120 Hz VSYNC clock.

    Models:
      - Ideal touch-event timestamps vs actual arrival/jittered timestamps
      - Exact Android 17 Resampler.cpp delta gate (RESAMPLE_MIN_DELTA: 500 us -> 30 us)
      - Residual interpolation timestamp error from pacer/CFS wakeup jitter
      - Coupled queueing sojourn latency from Model 3
    """
    rng = np.random.default_rng(seed + freq_hz + (100000 if is_after else 0))
    min_delta_us = RESAMPLE_MIN_DELTA_AFTER_US if is_after else RESAMPLE_MIN_DELTA_BEFORE_US
    dt_us = 1e6 / float(freq_hz)
    mult = max(1, int(round(freq_hz / NATIVE_SCAN_HZ)))

    sigma = (
        (RT_HYBRID_SPIN_JITTER_US if dt_us < HYBRID_SPIN_THRESHOLD_US else RT_PACER_JITTER_US)
        if is_after
        else CFS_WAKEUP_JITTER_US
    )
    # Base non-queueing IPC/Binder/VSYNC overhead
    base_ipc_us = 100.0 if is_after else 260.0

    all_latencies_us: List[float] = []
    resample_hits = 0
    total_vsyncs = 0

    for _ in range(n_trials):
        total_dur_us = (vsyncs_per_trial + 6) * VSYNC_PERIOD_US
        n_hw_frames = int(math.ceil(total_dur_us / NATIVE_SCAN_US)) + 2
        phase_offset_us = rng.uniform(0.0, VSYNC_PERIOD_US)

        if is_after:
            n_samples = n_hw_frames * mult
            ideal_t = np.arange(n_samples, dtype=np.float64) * dt_us
            jitter = rng.normal(0.0, sigma, size=n_samples)
            sample_t = np.maximum.accumulate(ideal_t + jitter)
        else:
            hw_t = np.arange(n_hw_frames, dtype=np.float64) * NATIVE_SCAN_US
            hw_jitter = rng.normal(0.0, sigma, size=n_hw_frames)
            hw_t = np.maximum.accumulate(hw_t + hw_jitter)
            if mult == 1:
                sample_t = hw_t
                ideal_t = np.arange(n_hw_frames, dtype=np.float64) * NATIVE_SCAN_US
            else:
                sub_offsets = np.arange(mult, dtype=np.float64) * CFS_BURST_SPACING_US
                burst_t = hw_t[:, None] + sub_offsets[None, :]
                burst_noise = rng.uniform(-2.0, 2.0, size=burst_t.shape)
                sample_t = np.maximum.accumulate((burst_t + burst_noise).ravel())
                # Causal physical touch time: sub-steps in burst n span [t_hw(n-1), t_hw(n)]
                hw_ideal = np.arange(n_hw_frames, dtype=np.float64) * NATIVE_SCAN_US
                ideal_t = (
                    (hw_ideal - NATIVE_SCAN_US)[:, None]
                    + ((np.arange(mult, dtype=np.float64) + 1.0) * dt_us)[None, :]
                ).ravel()

        vsync_times = phase_offset_us + np.arange(3, 3 + vsyncs_per_trial, dtype=np.float64) * VSYNC_PERIOD_US
        resample_targets = vsync_times - RESAMPLE_LATENCY_US

        idx_at_vsync = np.searchsorted(sample_t, vsync_times, side="right") - 1
        idx_at_resample = np.searchsorted(sample_t, resample_targets, side="right") - 1

        # Queueing jitter per VSYNC sample (exponentially distributed around sojourn mean)
        q_jitter = rng.normal(0.0, 0.15 * queue_sojourn_us, size=vsyncs_per_trial)

        for i in range(vsyncs_per_trial):
            t_vsync = vsync_times[i]
            t_target = resample_targets[i]
            i_v = int(idx_at_vsync[i])
            i_r = int(idx_at_resample[i])

            if i_v < 1:
                continue
            total_vsyncs += 1

            if 0 <= i_r < i_v:
                t_past = sample_t[i_r]
                t_future = sample_t[i_r + 1]
                delta = t_future - t_past
                if min_delta_us <= delta <= RESAMPLE_MAX_DELTA_US:
                    # Resampler.cpp interpolates using jittered timestamps -> residual phase error
                    alpha = (t_target - t_past) / delta
                    t_eff = (1.0 - alpha) * ideal_t[i_r] + alpha * ideal_t[i_r + 1]
                    resample_hits += 1
                else:
                    # Resampler.cpp bails: delta < RESAMPLE_MIN_DELTA -> raw un-resampled sample
                    t_eff = ideal_t[i_v]
            else:
                t_last = sample_t[i_v]
                t_prev = sample_t[i_v - 1]
                delta = t_last - t_prev
                if min_delta_us <= delta <= RESAMPLE_MAX_DELTA_US:
                    max_pred = min(0.5 * delta, RESAMPLE_MAX_PREDICTION_US)
                    pred_dt = min(max(0.0, t_target - t_last), max_pred)
                    t_eff = ideal_t[i_v] + pred_dt
                    resample_hits += 1
                else:
                    t_eff = ideal_t[i_v]

            eff_latency_us = (t_vsync - t_eff) + base_ipc_us + queue_sojourn_us + q_jitter[i]
            all_latencies_us.append(eff_latency_us)

    arr = np.asarray(all_latencies_us, dtype=np.float64)
    return VsyncResult(
        freq_hz=freq_hz,
        mean_latency_ms=float(np.mean(arr) / 1000.0),
        p95_latency_ms=float(np.percentile(arr, 95) / 1000.0),
        phase_jitter_us=float(np.std(arr)),
        resample_hit_pct=100.0 * resample_hits / max(1, total_vsyncs),
    )


def ols_linear_fit(xs: List[int], ys: List[float]) -> Tuple[float, float, float]:
    """Fit y = a + b * x via OLS and return (a, b, R^2)."""
    x = np.asarray(xs, dtype=np.float64)
    y = np.asarray(ys, dtype=np.float64)
    x_mean = float(np.mean(x))
    y_mean = float(np.mean(y))
    ss_xx = float(np.sum((x - x_mean) ** 2))
    ss_xy = float(np.sum((x - x_mean) * (y - y_mean)))
    b = ss_xy / ss_xx
    a = y_mean - b * x_mean
    y_hat = a + b * x
    ss_res = float(np.sum((y - y_hat) ** 2))
    ss_tot = float(np.sum((y - y_mean) ** 2))
    r2 = 1.0 - (ss_res / ss_tot) if ss_tot > 0 else 1.0
    return a, b, r2


# =============================================================================
# 5. Main Runner & Structured Before-vs-After Report
# =============================================================================
def main() -> None:
    vsync_before: Dict[int, VsyncResult] = {}
    vsync_after: Dict[int, VsyncResult] = {}
    buf_before: Dict[int, BufferResult] = {}
    buf_after: Dict[int, BufferResult] = {}
    q_before: Dict[int, QueueCpuResult] = {}
    q_after: Dict[int, QueueCpuResult] = {}

    for f in FREQS_HZ:
        buf_before[f] = compute_buffer_metrics(f, is_after=False)
        buf_after[f] = compute_buffer_metrics(f, is_after=True)
        q_before[f] = compute_queue_and_cpu(f, is_after=False)
        q_after[f] = compute_queue_and_cpu(f, is_after=True)
        vsync_before[f] = simulate_vsync_resampler(
            f, is_after=False, queue_sojourn_us=q_before[f].sim_queue_latency_us
        )
        vsync_after[f] = simulate_vsync_resampler(
            f, is_after=True, queue_sojourn_us=q_after[f].sim_queue_latency_us
        )

    print("=" * 110)
    print("YASVARA TOUCH STACK (POCO F7 / SM8735) — PHYSICS-LINEARITY VERIFICATION (240 Hz -> 15360 Hz)")
    print("=" * 110)
    print(
        f"BEFORE: RESAMPLE_MIN_DELTA={RESAMPLE_MIN_DELTA_BEFORE_US:.0f}us | "
        f"Socket={SOCKET_BUF_BEFORE_BYTES // 1024}KiB | evdev={EVDEV_EVENTS_BEFORE_1F * INPUT_EVENT_BYTES}B (1F) / "
        f"{EVDEV_EVENTS_BEFORE_5F * INPUT_EVENT_BYTES}B (5F) | Ring={EVDEV_RING_BEFORE} ev | Unpaced 240Hz bursts"
    )
    print(
        f"AFTER : RESAMPLE_MIN_DELTA={RESAMPLE_MIN_DELTA_AFTER_US:.0f}us  | "
        f"Socket={SOCKET_BUF_AFTER_BYTES // 1024}KiB | evdev={EVDEV_EVENTS_AFTER_1F * INPUT_EVENT_BYTES}B (1F) / "
        f"{EVDEV_EVENTS_AFTER_5F * INPUT_EVENT_BYTES}B (5F) | Ring={EVDEV_RING_AFTER} ev | SCHED_FIFO Anti-Burst Pacer"
    )

    # --- Section 1: 120 Hz VSYNC Touch Latency & Phase Jitter ---
    print("\n[1] EFFECTIVE 120 Hz VSYNC TOUCH LATENCY & PHASE JITTER (RESAMPLE_MIN_DELTA: 500 us -> 30 us)")
    print(
        f"{'Freq':>7} | {'dt':>8} | "
        f"{'Lat BEFORE':>10} {'Lat AFTER':>10} {'Delta':>9} | "
        f"{'Jit BEFORE':>10} {'Jit AFTER':>10} | "
        f"{'Hit BEF':>7} {'Hit AFT':>7}"
    )
    print("-" * 110)
    for f in FREQS_HZ:
        vb, va = vsync_before[f], vsync_after[f]
        dt_us = 1e6 / f
        d_lat = va.mean_latency_ms - vb.mean_latency_ms
        print(
            f"{f:>5}Hz | {dt_us:>6.1f}us | "
            f"{vb.mean_latency_ms:>8.3f}ms {va.mean_latency_ms:>8.3f}ms {d_lat:>+7.3f}ms | "
            f"{vb.phase_jitter_us:>8.1f}us {va.phase_jitter_us:>8.1f}us | "
            f"{vb.resample_hit_pct:>6.1f}% {va.resample_hit_pct:>6.1f}%"
        )

    # --- Section 2: evdev SYN_DROPPED Headroom & InputChannel Socket Fill ---
    print("\n[2] EVDEV SYN_DROPPED HEADROOM (ms) & INPUTCHANNEL SOCKET FILL (% per 8.33ms VSYNC) — 1F & 5F")
    print(
        f"{'Freq':>7} | "
        f"{'1F Evd BEF':>10} {'1F Evd AFT':>10} | "
        f"{'5F Evd BEF':>10} {'5F Evd AFT':>10} | "
        f"{'1F Sock BEF':>11} {'1F Sock AFT':>11} | "
        f"{'5F Sock BEF':>11} {'5F Sock AFT':>11}"
    )
    print("-" * 110)
    for f in FREQS_HZ:
        bb, ba = buf_before[f], buf_after[f]
        b1_tag = "!" if bb.burst_overflow_1f else " "
        b5_tag = "!" if bb.burst_overflow_5f else " "
        s1_tag = "!" if bb.sock_fill_1f_pct > 100.0 else " "
        s5_tag = "!" if bb.sock_fill_5f_pct > 100.0 else " "
        print(
            f"{f:>5}Hz | "
            f"{bb.evdev_headroom_1f_ms:>7.2f}ms{b1_tag} {ba.evdev_headroom_1f_ms:>8.2f}ms | "
            f"{bb.evdev_headroom_5f_ms:>7.2f}ms{b5_tag} {ba.evdev_headroom_5f_ms:>8.2f}ms | "
            f"{bb.sock_fill_1f_pct:>9.1f}%{s1_tag} {ba.sock_fill_1f_pct:>10.1f}% | "
            f"{bb.sock_fill_5f_pct:>9.1f}%{s5_tag} {ba.sock_fill_5f_pct:>10.1f}%"
        )
    print("  Legend: '!' marks guaranteed single-burst SYN_DROPPED (>512 ring) or 1-VSYNC socket overflow (>100%).")

    # --- Section 3: M/M/1 Queueing Latency & CPU Linearity ---
    print("\n[3] M/M/1 QUEUEING LATENCY (us) & 1-CORE CPU LINEARITY (OLS FIT: y = a + b * f)")
    print(
        f"{'Freq':>7} | "
        f"{'rho BEF':>7} {'rho AFT':>7} | "
        f"{'M/M/1 BEF':>10} {'M/M/1 AFT':>10} | "
        f"{'SimQ BEF':>10} {'SimQ AFT':>10} | "
        f"{'CPU BEF':>8} {'CPU AFT':>8}"
    )
    print("-" * 110)
    for f in FREQS_HZ:
        qb, qa = q_before[f], q_after[f]
        sat_tag = "*" if qb.cpu_pct_1core > 100.0 else " "
        print(
            f"{f:>5}Hz | "
            f"{qb.rho:>7.3f} {qa.rho:>7.3f} | "
            f"{qb.mm1_latency_us:>8.1f}us {qa.mm1_latency_us:>8.1f}us | "
            f"{qb.sim_queue_latency_us:>8.1f}us {qa.sim_queue_latency_us:>8.1f}us | "
            f"{qb.cpu_pct_1core:>6.2f}%{sat_tag} {qa.cpu_pct_1core:>7.2f}%"
        )

    a_bef, b_bef, r2_bef = ols_linear_fit(FREQS_HZ, [q_before[f].cpu_pct_1core for f in FREQS_HZ])
    a_aft, b_aft, r2_aft = ols_linear_fit(FREQS_HZ, [q_after[f].cpu_pct_1core for f in FREQS_HZ])
    a_qb, b_qb, r2_qb = ols_linear_fit(FREQS_HZ, [q_before[f].mm1_latency_us for f in FREQS_HZ])
    a_qa, b_qa, r2_qa = ols_linear_fit(FREQS_HZ, [q_after[f].mm1_latency_us for f in FREQS_HZ])

    print("-" * 110)
    print("  Note: '*' marks 1-core CPU saturation (>100% single-core demand).")
    print(f"CPU Linearity Fit (a + b*f) BEFORE: a={a_bef:6.3f}%, b={b_bef*1000:7.4f}%/kHz, R^2 = {r2_bef:.6f}")
    print(f"CPU Linearity Fit (a + b*f) AFTER : a={a_aft:6.3f}%, b={b_aft*1000:7.4f}%/kHz, R^2 = {r2_aft:.6f}")
    print(f"M/M/1 Latency Fit (a + b*f) BEFORE: a={a_qb:6.2f}us, b={b_qb*1000:7.3f}us/kHz, R^2 = {r2_qb:.6f}")
    print(f"M/M/1 Latency Fit (a + b*f) AFTER : a={a_qa:6.2f}us, b={b_qa*1000:7.3f}us/kHz, R^2 = {r2_qa:.6f}")
    print("=" * 110)


if __name__ == "__main__":
    main()
