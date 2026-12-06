// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Deterministic SPEC-0047 §7.4 automated root-cause diagnoser for Jejak sessions.

use crate::json::JsonBuf;

use super::session::JejakReport;

#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Severity {
    High = 3,
    Medium = 2,
    Low = 1,
}

impl Severity {
    pub fn as_bytes(self) -> &'static [u8] {
        match self {
            Severity::High => b"high",
            Severity::Medium => b"medium",
            Severity::Low => b"low",
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    pub id: &'static [u8],
    pub severity: Severity,
    pub stage: &'static [u8],
    pub impact_frames: u32,
    pub impact_permille: u16,
    pub max_us: u32,
    pub detail_id: i32,
    pub hint: &'static [u8],
}

/// Evaluates all SPEC-0047 §7.4 diagnosis rules in O(1) over a finalized [`JejakReport`].
/// Writes findings into `out` sorted by severity (highest first), returning count written.
pub fn diagnose(rep: &JejakReport, out: &mut [Finding; 16]) -> usize {
    let mut n = 0usize;
    let mut push = |f: Finding| {
        if n < out.len() {
            out[n] = f;
            n += 1;
        }
    };

    // 1. BLACK_FRAME_FLASH (1-frame visual glitch caught by --scene diff)
    if rep.scene.black_frame_flashes > 0 {
        push(Finding {
            id: b"BLACK_FRAME_FLASH",
            severity: Severity::High,
            stage: b"sf_scene",
            impact_frames: rep.scene.black_frame_flashes,
            impact_permille: 0,
            max_us: 0,
            detail_id: rep.scene.first_anomaly_layer_id,
            hint: b"Visible layer had NONE/black buffer before first buffer latch; sync BLAST transaction or defer show()",
        });
    }

    // 2. ALPHA_OR_BOUNDS_FLICKER
    if rep.scene.alpha_bounds_flickers > 0 {
        push(Finding {
            id: b"ALPHA_OR_BOUNDS_FLICKER",
            severity: Severity::High,
            stage: b"sf_scene",
            impact_frames: rep.scene.alpha_bounds_flickers,
            impact_permille: 0,
            max_us: 0,
            detail_id: rep.scene.first_anomaly_layer_id,
            hint: b"Layer alpha or bounds flickered within <=3 frames; eliminate transient layout/visibility pass",
        });
    }

    // 3. BLUR_CACHE_THRASH (RenderEngine Kaca-RT / blur cache miss > 50%)
    if rep.blur.blur_frames >= 10 && rep.blur.cache_hit_permille < 500 {
        push(Finding {
            id: b"BLUR_CACHE_THRASH",
            severity: Severity::High,
            stage: b"re_blur",
            impact_frames: rep.blur.cache_misses,
            impact_permille: 1000u16.saturating_sub(rep.blur.cache_hit_permille),
            max_us: rep.blur.re_cpu_max_us,
            detail_id: rep.blur.top_invalidator_layer_id,
            hint: b"Backdrop blur cache hit <50%; inspect detail_id (invalidating layer) or BlurRegion invalidation",
        });
    }

    // 4. BLUR_OVER_BUDGET (RE CPU or GPU blur pass exceeds 4 ms @ 120 Hz)
    if rep.blur.blur_frames > 0 && (rep.blur.re_cpu_p95_us > 4000 || rep.blur.re_gpu_p95_us > 4000)
    {
        push(Finding {
            id: b"BLUR_OVER_BUDGET",
            severity: Severity::High,
            stage: b"re_blur",
            impact_frames: rep.blur.blur_frames,
            impact_permille: 0,
            max_us: rep.blur.re_cpu_p95_us.max(rep.blur.re_gpu_p95_us),
            detail_id: rep.blur.max_radius_seen as i32,
            hint: b"RenderEngine blur P95 >4ms; reduce blur passes, lower downscale, or enable Kaca-RT cache",
        });
    }

    // 5. SF_GPU_DEADLINE_MISSED
    if rep.sf_gpu_missed_frames > 0 || rep.blur.sf_gpu_missed > 0 {
        let cnt = rep.sf_gpu_missed_frames.max(rep.blur.sf_gpu_missed);
        push(Finding {
            id: b"SF_GPU_DEADLINE_MISSED",
            severity: Severity::High,
            stage: b"sf_gpu",
            impact_frames: cnt,
            impact_permille: if rep.frames > 0 {
                ((cnt as u64 * 1000) / rep.frames as u64).min(1000) as u16
            } else {
                0
            },
            max_us: rep.sf_gpu_p95_us,
            detail_id: 0,
            hint: b"SurfaceFlinger GPU composition missed deadline; reduce CLIENT layers or blur cost",
        });
    }

    // 6. APP_DEADLINE_MISSED
    if rep.app_missed_frames > 0 && rep.janky_permille >= 10 {
        push(Finding {
            id: b"APP_DEADLINE_MISSED",
            severity: if rep.janky_permille >= 30 {
                Severity::High
            } else {
                Severity::Medium
            },
            stage: b"app_ui_rt",
            impact_frames: rep.app_missed_frames,
            impact_permille: if rep.frames > 0 {
                ((rep.app_missed_frames as u64 * 1000) / rep.frames as u64).min(1000) as u16
            } else {
                0
            },
            max_us: rep.p99_us,
            detail_id: rep.worst_frames[0].layer_id,
            hint: b"App missed frame deadline; inspect UI measure/layout, RenderThread sync, or main-thread IPC",
        });
    }

    // 7. SF_CPU_DEADLINE_MISSED
    if rep.sf_cpu_missed_frames > 0 {
        push(Finding {
            id: b"SF_CPU_DEADLINE_MISSED",
            severity: Severity::High,
            stage: b"sf_cpu",
            impact_frames: rep.sf_cpu_missed_frames,
            impact_permille: if rep.frames > 0 {
                ((rep.sf_cpu_missed_frames as u64 * 1000) / rep.frames as u64).min(1000) as u16
            } else {
                0
            },
            max_us: rep.sf_cpu_p95_us,
            detail_id: 0,
            hint: b"SurfaceFlinger main thread missed commit/composite deadline; check FastFlip/LayerGate/cpuset",
        });
    }

    // 8. HWC_CLIENT_COMPOSITION
    if rep.gpu_comp_permille > 100 || rep.scene.idle_client_events > 0 {
        push(Finding {
            id: b"HWC_CLIENT_COMPOSITION",
            severity: if rep.gpu_comp_permille > 400 {
                Severity::High
            } else {
                Severity::Medium
            },
            stage: b"hwc_comp",
            impact_frames: rep.gpu_comp_frames.max(rep.scene.idle_client_events),
            impact_permille: rep.gpu_comp_permille,
            max_us: rep.sf_gpu_p95_us,
            detail_id: rep.scene.last_client_layer_id,
            hint: b"Layers fell back to GPU CLIENT composition; audit blur bounds, alpha, or SDM idle fallback",
        });
    }

    // 9. BUFFER_STUFFING
    if rep.frames >= 20 && (rep.buffer_stuffing_frames as u64 * 1000) / rep.frames as u64 > 50 {
        push(Finding {
            id: b"BUFFER_STUFFING",
            severity: Severity::Medium,
            stage: b"app_queue",
            impact_frames: rep.buffer_stuffing_frames,
            impact_permille: ((rep.buffer_stuffing_frames as u64 * 1000) / rep.frames as u64)
                .min(1000) as u16,
            max_us: rep.p95_us,
            detail_id: 0,
            hint: b"App producing ahead of display cadence (buffer stuffing); adds 1-2 frames latency",
        });
    }

    // 10. DISPLAY_MODE_SWITCH
    if rep.display_mode_jank_frames > 0 {
        push(Finding {
            id: b"DISPLAY_MODE_SWITCH",
            severity: Severity::Low,
            stage: b"display_hal",
            impact_frames: rep.display_mode_jank_frames,
            impact_permille: 0,
            max_us: rep.max_us,
            detail_id: 0,
            hint: b"LTPO/VRR refresh-rate switch overlapped active animation; tune Yasvara-Pace hysteresis",
        });
    }

    // 11. GPU_THERMAL_THROTTLE
    if rep.peak_skin_c10 >= 430 || rep.peak_gpu_c10 >= 750 {
        push(Finding {
            id: b"GPU_THERMAL_THROTTLE",
            severity: Severity::Medium,
            stage: b"thermal",
            impact_frames: 0,
            impact_permille: rep.avg_gpu_permille,
            max_us: 0,
            detail_id: rep.peak_skin_c10 as i32,
            hint: b"Elevated skin/GPU temperature during capture; check thermal ceiling and blur GPU load",
        });
    }

    // 12. SELF_OVERHEAD_ALERT
    if rep.pantau_drops > 0 || rep.self_max_tick_us > 400 {
        push(Finding {
            id: b"SELF_OVERHEAD_ALERT",
            severity: Severity::Low,
            stage: b"pantaud",
            impact_frames: rep.pantau_drops,
            impact_permille: 0,
            max_us: rep.self_max_tick_us,
            detail_id: 0,
            hint: b"Pantau tap ring dropped records or tick exceeded 400us budget",
        });
    }

    // Stable sort by severity descending (High -> Medium -> Low).
    out[..n].sort_by(|a, b| (b.severity as u8).cmp(&(a.severity as u8)));
    n
}

pub fn emit_diagnose_json(
    buf: &mut [u8],
    tag: &[u8],
    rep: &JejakReport,
    findings: &[Finding],
) -> usize {
    let mut j = JsonBuf::new(buf);
    j.raw(b"{\"v\":1,\"cmd\":\"jejak_diagnose\"");
    j.kv_str(true, b"tag", tag);
    j.raw(b",\"summary\":{");
    j.kv_u64(false, b"frames", rep.frames as u64);
    j.kv_u64(true, b"janky_frames", rep.janky_frames as u64);
    j.kv_u64(true, b"janky_permille", rep.janky_permille as u64);
    j.kv_u64(true, b"avg_fps_x100", rep.avg_fps_x100 as u64);
    j.kv_u64(true, b"low1_fps_x100", rep.low1_fps_x100 as u64);
    j.kv_u64(true, b"p50_us", rep.p50_us as u64);
    j.kv_u64(true, b"p95_us", rep.p95_us as u64);
    j.kv_u64(true, b"p99_us", rep.p99_us as u64);
    j.kv_u64(true, b"gpu_comp_permille", rep.gpu_comp_permille as u64);
    j.kv_u64(true, b"blur_frames", rep.blur.blur_frames as u64);
    j.kv_u64(true, b"blur_cache_hit_permille", rep.blur.cache_hit_permille as u64);
    j.kv_u64(true, b"re_cpu_p95_us", rep.blur.re_cpu_p95_us as u64);
    j.kv_u64(true, b"mj_per_frame_x100", rep.mj_per_frame_x100 as u64);
    j.raw(b"},\"findings\":[");
    for (i, f) in findings.iter().enumerate() {
        if i > 0 {
            j.byte(b',');
        }
        j.byte(b'{');
        j.kv_str(false, b"id", f.id);
        j.kv_str(true, b"severity", f.severity.as_bytes());
        j.kv_str(true, b"stage", f.stage);
        j.kv_u64(true, b"impact_frames", f.impact_frames as u64);
        j.kv_u64(true, b"impact_permille", f.impact_permille as u64);
        j.kv_u64(true, b"max_us", f.max_us as u64);
        j.kv_i64(true, b"detail_id", f.detail_id as i64);
        j.kv_str(true, b"hint", f.hint);
        j.byte(b'}');
    }
    j.raw(b"]}\n");
    j.len()
}
