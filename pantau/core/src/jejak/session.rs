// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Jejak capture session store, 30 s retroactive flight-recorder ring, O(N) analyzer, A/B diff
//! engine, and zero-alloc streaming JSON emitters.

use pantau_tap::wire::{BlurRec, FrameRec, LayerDeltaRec, FRAME_FLAG_DROPPED, FRAME_FLAG_GPU_COMP};

use crate::abi::SnapshotCopy;
use crate::json::JsonBuf;

use super::codec::encode_jjk1;
use super::diagnose::{diagnose, emit_diagnose_json, Finding, Severity};
use super::LatencyHist;

/// SurfaceFlinger `JankType` bitmasks (from `gui/JankInfo.h`).
const JANK_DISPLAY_HAL: u16 = 1 << 0;
const JANK_SF_CPU_DEADLINE_MISSED: u16 = 1 << 1;
const JANK_SF_GPU_DEADLINE_MISSED: u16 = 1 << 2;
const JANK_APP_DEADLINE_MISSED: u16 = 1 << 3;
const JANK_BUFFER_STUFFING: u16 = 1 << 6;
const JANK_SF_SCHEDULING: u16 = 1 << 8;

pub const MAX_STORED_SESSIONS: usize = 8;
pub const MAX_ACTIVE_FRAMES: usize = 16_384; // ~2.2 min @ 120 fps
pub const MAX_ACTIVE_BLURS: usize = 8_192;
pub const MAX_ACTIVE_DELTAS: usize = 8_192;
pub const MAX_CONTEXT_SAMPLES: usize = 512;
pub const FLIGHT_FRAMES_CAP: usize = 4_096; // ~34 s @ 120 fps (~256 KB)
pub const FLIGHT_BLURS_CAP: usize = 1_024;
pub const FLIGHT_DELTAS_CAP: usize = 1_024;

#[derive(Copy, Clone, Debug, Default)]
pub struct ContextSample {
    pub ts_ns: u64,
    pub cpu_total_permille: u16,
    pub gpu_busy_permille: u16,
    pub gpu_mhz: u16,
    pub power_mw: u32,
    pub cpu_c10: i16,
    pub gpu_c10: i16,
    pub skin_c10: i16,
    pub avail_ram_kb: u32,
    pub refresh_hz: u16,
    pub self_tick_us: u32,
}

#[derive(Copy, Clone, Debug, Default)]
pub struct WorstFrame {
    pub present_ns: i64,
    pub interval_us: u32,
    pub uid: u32,
    pub layer_id: i32,
    pub app_us: i32,
    pub sf_cpu_us: i32,
    pub sf_gpu_us: i32,
    pub jank_legacy: u16,
    pub flags: u8,
}

#[derive(Copy, Clone, Debug, Default)]
pub struct BlurSummary {
    pub blur_frames: u32,
    pub re_cpu_p50_us: u32,
    pub re_cpu_p95_us: u32,
    pub re_cpu_max_us: u32,
    pub re_gpu_p50_us: u32,
    pub re_gpu_p95_us: u32,
    pub blur_pass_p50_us: u32,
    pub blur_pass_p95_us: u32,
    pub cache_hits: u32,
    pub cache_misses: u32,
    pub cache_hit_permille: u16,
    pub max_radius_seen: u16,
    pub top_invalidator_layer_id: i32,
    pub top_invalidator_count: u32,
    pub hwc_device_avg_x10: u16,
    pub client_layers_avg_x10: u16,
    pub sf_gpu_missed: u32,
}

#[derive(Copy, Clone, Debug, Default)]
pub struct SceneAnomaly {
    pub display_frame_ns: i64,
    pub layer_id: i32,
    pub name_hash: u64,
    pub z: i32,
    pub alpha_u16: u16,
    pub bg_blur_radius: u16,
    pub buffer_state: u8,
    pub comp_type: u8,
    pub kind: u8, // 1=black_flash, 2=flicker, 3=client_comp
}

#[derive(Copy, Clone, Debug, Default)]
pub struct SceneSummary {
    pub deltas: u32,
    pub black_frame_flashes: u32,
    pub alpha_bounds_flickers: u32,
    pub idle_client_events: u32,
    pub first_anomaly_layer_id: i32,
    pub last_client_layer_id: i32,
    pub anomaly_count: u8,
    pub anomalies: [SceneAnomaly; 12],
}

#[derive(Copy, Clone, Debug, Default)]
pub struct JejakReport {
    pub start_ns: i64,
    pub end_ns: i64,
    pub duration_ms: u32,
    pub target_uid: u32,
    pub frames: u32,
    pub janky_frames: u32,
    pub janky_permille: u16,
    pub dropped_frames: u32,
    pub stutter_frames: u32,
    pub max_consec_jank: u16,
    pub avg_fps_x100: u16,
    pub low1_fps_x100: u16,
    pub low01_fps_x100: u16,
    pub p50_us: u32,
    pub p90_us: u32,
    pub p95_us: u32,
    pub p99_us: u32,
    pub p999_us: u32,
    pub max_us: u32,
    pub app_p50_us: u32,
    pub app_p95_us: u32,
    pub sf_cpu_p50_us: u32,
    pub sf_cpu_p95_us: u32,
    pub sf_gpu_p50_us: u32,
    pub sf_gpu_p95_us: u32,
    pub gpu_comp_frames: u32,
    pub gpu_comp_permille: u16,
    pub app_missed_frames: u32,
    pub sf_cpu_missed_frames: u32,
    pub sf_gpu_missed_frames: u32,
    pub buffer_stuffing_frames: u32,
    pub display_mode_jank_frames: u32,
    pub avg_mw: u32,
    pub mj_per_frame_x100: u32,
    pub avg_cpu_permille: u16,
    pub avg_gpu_permille: u16,
    pub peak_cpu_c10: i16,
    pub peak_gpu_c10: i16,
    pub peak_skin_c10: i16,
    pub self_max_tick_us: u32,
    pub pantau_drops: u32,
    pub jjk1_bytes: u32,
    pub worst_count: u8,
    pub worst_frames: [WorstFrame; 10],
    pub blur: BlurSummary,
    pub scene: SceneSummary,
}

#[derive(Copy, Clone, Debug, Default)]
pub struct JejakDiff {
    pub d_p50_us: i64,
    pub d_p95_us: i64,
    pub d_p99_us: i64,
    pub d_low1_fps_x100: i32,
    pub d_janky_permille: i32,
    pub d_gpu_comp_permille: i32,
    pub d_re_cpu_p95_us: i64,
    pub d_blur_cache_hit_permille: i32,
    pub d_mj_per_frame_x100: i64,
    pub regression: bool,
}

#[derive(Clone, Debug)]
pub struct StoredSession {
    pub tag_len: u8,
    pub tag: [u8; 32],
    pub report: JejakReport,
    pub jjk1: Vec<u8>,
}

impl StoredSession {
    pub fn tag_bytes(&self) -> &[u8] {
        &self.tag[..self.tag_len as usize]
    }
}

/// Retroactive 30 s circular buffer (allocated lazily when Jejak is first armed).
struct FlightRing {
    frames: Vec<FrameRec>,
    frame_head: usize,
    frame_len: usize,
    blurs: Vec<BlurRec>,
    blur_head: usize,
    blur_len: usize,
    deltas: Vec<LayerDeltaRec>,
    delta_head: usize,
    delta_len: usize,
}

impl FlightRing {
    fn new() -> Self {
        Self {
            frames: Vec::new(),
            frame_head: 0,
            frame_len: 0,
            blurs: Vec::new(),
            blur_head: 0,
            blur_len: 0,
            deltas: Vec::new(),
            delta_head: 0,
            delta_len: 0,
        }
    }

    fn ensure_allocated(&mut self) {
        if self.frames.is_empty() {
            self.frames = vec![FrameRec::default(); FLIGHT_FRAMES_CAP];
            self.blurs = vec![BlurRec::default(); FLIGHT_BLURS_CAP];
            self.deltas = vec![LayerDeltaRec::default(); FLIGHT_DELTAS_CAP];
        }
    }

    #[inline]
    fn push_frame(&mut self, rec: FrameRec) {
        if self.frames.is_empty() {
            return;
        }
        self.frames[self.frame_head] = rec;
        self.frame_head = (self.frame_head + 1) % self.frames.len();
        if self.frame_len < self.frames.len() {
            self.frame_len += 1;
        }
    }

    #[inline]
    fn push_blur(&mut self, rec: BlurRec) {
        if self.blurs.is_empty() {
            return;
        }
        self.blurs[self.blur_head] = rec;
        self.blur_head = (self.blur_head + 1) % self.blurs.len();
        if self.blur_len < self.blurs.len() {
            self.blur_len += 1;
        }
    }

    #[inline]
    fn push_delta(&mut self, rec: LayerDeltaRec) {
        if self.deltas.is_empty() {
            return;
        }
        self.deltas[self.delta_head] = rec;
        self.delta_head = (self.delta_head + 1) % self.deltas.len();
        if self.delta_len < self.deltas.len() {
            self.delta_len += 1;
        }
    }

    fn snapshot_into(
        &self,
        out_f: &mut Vec<FrameRec>,
        out_b: &mut Vec<BlurRec>,
        out_d: &mut Vec<LayerDeltaRec>,
    ) {
        out_f.clear();
        if self.frame_len > 0 {
            let start = (self.frame_head + self.frames.len() - self.frame_len) % self.frames.len();
            for i in 0..self.frame_len {
                out_f.push(self.frames[(start + i) % self.frames.len()]);
            }
        }
        out_b.clear();
        if self.blur_len > 0 {
            let start = (self.blur_head + self.blurs.len() - self.blur_len) % self.blurs.len();
            for i in 0..self.blur_len {
                out_b.push(self.blurs[(start + i) % self.blurs.len()]);
            }
        }
        out_d.clear();
        if self.delta_len > 0 {
            let start = (self.delta_head + self.deltas.len() - self.delta_len) % self.deltas.len();
            for i in 0..self.delta_len {
                out_d.push(self.deltas[(start + i) % self.deltas.len()]);
            }
        }
    }
}

/// Active & historical Jejak recording manager owned by [`crate::Engine`].
pub struct JejakStore {
    pub active: bool,
    pub tap_sf_mask: u32,
    pub tap_uid_mode: u32,
    pub tap_ttl_sec: u32,
    active_tag_len: u8,
    active_tag: [u8; 32],
    start_ns: i64,
    drops: u32,
    seq: u32,

    // Pre-allocated active buffers (0 alloc during ingest!).
    frames: Vec<FrameRec>,
    blurs: Vec<BlurRec>,
    deltas: Vec<LayerDeltaRec>,
    contexts: Vec<ContextSample>,

    flight: FlightRing,
    stored: Vec<StoredSession>,
}

impl Default for JejakStore {
    fn default() -> Self {
        Self::new()
    }
}

impl JejakStore {
    pub fn new() -> Self {
        Self {
            active: false,
            tap_sf_mask: 0,
            tap_uid_mode: 0,
            tap_ttl_sec: 0,
            active_tag_len: 0,
            active_tag: [0; 32],
            start_ns: 0,
            drops: 0,
            seq: 0,
            frames: Vec::new(),
            blurs: Vec::new(),
            deltas: Vec::new(),
            contexts: Vec::new(),
            flight: FlightRing::new(),
            stored: Vec::new(),
        }
    }

    pub fn active_tag_bytes(&self) -> &[u8] {
        &self.active_tag[..self.active_tag_len as usize]
    }

    fn set_tag(dst: &mut [u8; 32], src: &[u8]) -> u8 {
        let n = src.len().min(32);
        dst[..n].copy_from_slice(&src[..n]);
        n as u8
    }

    /// Starts a new capture session; pre-reserves buffers once so steady-state ingest is 0-alloc.
    pub fn start(
        &mut self,
        tag: &[u8],
        uid_mode: u32,
        sf_mask: u32,
        ttl_sec: u32,
        now_ns: u64,
    ) {
        if self.frames.capacity() < MAX_ACTIVE_FRAMES {
            self.frames.reserve_exact(MAX_ACTIVE_FRAMES - self.frames.len());
        }
        if self.blurs.capacity() < MAX_ACTIVE_BLURS {
            self.blurs.reserve_exact(MAX_ACTIVE_BLURS - self.blurs.len());
        }
        if self.deltas.capacity() < MAX_ACTIVE_DELTAS {
            self.deltas.reserve_exact(MAX_ACTIVE_DELTAS - self.deltas.len());
        }
        if self.contexts.capacity() < MAX_CONTEXT_SAMPLES {
            self.contexts.reserve_exact(MAX_CONTEXT_SAMPLES - self.contexts.len());
        }
        self.flight.ensure_allocated();

        self.frames.clear();
        self.blurs.clear();
        self.deltas.clear();
        self.contexts.clear();
        self.drops = 0;
        self.start_ns = now_ns as i64;
        self.seq = self.seq.wrapping_add(1);

        if tag.is_empty() {
            let mut auto = [0u8; 32];
            let mut j = JsonBuf::new(&mut auto);
            j.raw(b"s");
            j.u64(self.seq as u64);
            let n = j.len();
            self.active_tag[..n].copy_from_slice(&auto[..n]);
            self.active_tag_len = n as u8;
        } else {
            self.active_tag_len = Self::set_tag(&mut self.active_tag, tag);
        }

        self.tap_uid_mode = if uid_mode == 0 { u32::MAX } else { uid_mode };
        self.tap_sf_mask = if sf_mask == 0 { 0b111 } else { sf_mask };
        self.tap_ttl_sec = if ttl_sec == 0 { 30 } else { ttl_sec.min(3600) };
        self.active = true;
    }

    /// Zero-allocation ingestion of raw drained `FrameRec` / `BlurRec` / `LayerDeltaRec` slices.
    pub fn ingest_raw(
        &mut self,
        frames: &[FrameRec],
        blurs: &[BlurRec],
        deltas: &[LayerDeltaRec],
        drops: u32,
    ) {
        self.drops = self.drops.saturating_add(drops);
        for &f in frames {
            self.flight.push_frame(f);
            if self.active && self.frames.len() < self.frames.capacity() {
                self.frames.push(f);
            }
        }
        for &b in blurs {
            self.flight.push_blur(b);
            if self.active && self.blurs.len() < self.blurs.capacity() {
                self.blurs.push(b);
            }
        }
        for &d in deltas {
            self.flight.push_delta(d);
            if self.active && self.deltas.len() < self.deltas.capacity() {
                self.deltas.push(d);
            }
        }
    }

    /// Appends a 1 Hz system snapshot sample to the active capture (0 alloc).
    pub fn push_context(&mut self, snap: &SnapshotCopy, now_ns: u64) {
        if !self.active || self.contexts.len() >= self.contexts.capacity() {
            return;
        }
        self.contexts.push(ContextSample {
            ts_ns: now_ns,
            cpu_total_permille: snap.cpu.total_permille,
            gpu_busy_permille: snap.gpu.busy_permille,
            gpu_mhz: snap.gpu.cur_mhz as u16,
            power_mw: snap.power.power_mw,
            cpu_c10: snap.thermal.cpu_deci_c,
            gpu_c10: snap.thermal.gpu_deci_c,
            skin_c10: snap.thermal.skin_deci_c,
            avail_ram_kb: snap.mem.avail_kb,
            refresh_hz: snap.display.refresh_hz,
            self_tick_us: snap.self_tick_us,
        });
    }

    /// Finalizes the active session, computes its [`JejakReport`] + `JJK1` blob, and stores it.
    pub fn stop(&mut self, now_ns: u64) -> Option<&StoredSession> {
        if !self.active {
            return self.stored.last();
        }
        self.active = false;
        self.tap_sf_mask = 0;
        self.tap_uid_mode = 0;
        self.tap_ttl_sec = 0;

        let end_ns = now_ns as i64;
        let mut rep = analyze_session(
            self.start_ns,
            end_ns,
            self.tap_uid_mode,
            &self.frames,
            &self.blurs,
            &self.deltas,
            &self.contexts,
            self.drops,
        );
        let mut jjk1 = Vec::new();
        encode_jjk1(
            rep.target_uid,
            rep.start_ns,
            rep.end_ns,
            &self.frames,
            &self.blurs,
            &mut jjk1,
        );
        rep.jjk1_bytes = jjk1.len() as u32;

        let mut tag = [0u8; 32];
        let tag_len = self.active_tag_len;
        tag[..tag_len as usize].copy_from_slice(&self.active_tag[..tag_len as usize]);
        self.insert_stored(StoredSession {
            tag_len,
            tag,
            report: rep,
            jjk1,
        });
        self.stored.last()
    }

    /// Freezes the retroactive 30 s flight-recorder ring into a named session.
    pub fn dump_ring(&mut self, tag: &[u8], now_ns: u64) -> Option<&StoredSession> {
        let mut rf = Vec::new();
        let mut rb = Vec::new();
        let mut rd = Vec::new();
        self.flight.snapshot_into(&mut rf, &mut rb, &mut rd);
        let start_ns = rf.first().map(|f| f.present_ns).unwrap_or(now_ns as i64);
        let end_ns = rf.last().map(|f| f.present_ns).unwrap_or(now_ns as i64);
        let mut rep = analyze_session(
            start_ns,
            end_ns,
            u32::MAX,
            &rf,
            &rb,
            &rd,
            &self.contexts,
            0,
        );
        let mut jjk1 = Vec::new();
        encode_jjk1(u32::MAX, start_ns, end_ns, &rf, &rb, &mut jjk1);
        rep.jjk1_bytes = jjk1.len() as u32;

        let mut tb = [0u8; 32];
        let tl = if tag.is_empty() {
            Self::set_tag(&mut tb, b"ring")
        } else {
            Self::set_tag(&mut tb, tag)
        };
        self.insert_stored(StoredSession {
            tag_len: tl,
            tag: tb,
            report: rep,
            jjk1,
        });
        self.stored.last()
    }

    fn insert_stored(&mut self, s: StoredSession) {
        if let Some(idx) = self.stored.iter().position(|x| x.tag_bytes() == s.tag_bytes()) {
            self.stored.remove(idx);
        } else if self.stored.len() >= MAX_STORED_SESSIONS {
            self.stored.remove(0);
        }
        self.stored.push(s);
    }

    pub fn find(&self, tag: &[u8]) -> Option<&StoredSession> {
        if tag.is_empty() || tag == b"latest" {
            self.stored.last()
        } else {
            self.stored.iter().rev().find(|s| s.tag_bytes() == tag)
        }
    }

    pub fn stored_sessions(&self) -> &[StoredSession] {
        &self.stored
    }

    pub fn active_counts(&self) -> (usize, usize, usize, u32) {
        (self.frames.len(), self.blurs.len(), self.deltas.len(), self.drops)
    }
}

/// Single-pass O(N) analyzer turning raw Frame/Blur/Scene/Context streams into a [`JejakReport`].
#[allow(clippy::too_many_arguments)]
pub fn analyze_session(
    start_ns: i64,
    end_ns: i64,
    target_uid: u32,
    frames: &[FrameRec],
    blurs: &[BlurRec],
    deltas: &[LayerDeltaRec],
    contexts: &[ContextSample],
    drops: u32,
) -> JejakReport {
    let mut rep = JejakReport {
        start_ns,
        end_ns,
        duration_ms: end_ns.saturating_sub(start_ns).max(0) as u32 / 1_000_000,
        target_uid,
        pantau_drops: drops,
        ..JejakReport::default()
    };

    // ── 1. Frame pacing & stage latencies ────────────────────────────────────────
    let mut interval_hist = LatencyHist::new();
    let mut app_hist = LatencyHist::new();
    let mut sf_cpu_hist = LatencyHist::new();
    let mut sf_gpu_hist = LatencyHist::new();

    let mut prev_present_ns: i64 = 0;
    let mut consec_jank: u16 = 0;
    let mut prev_interval_us: u32 = 0;

    for f in frames {
        rep.frames += 1;
        let is_dropped = (f.flags & FRAME_FLAG_DROPPED) != 0 || f.present_state == 2;
        if is_dropped {
            rep.dropped_frames += 1;
        }
        if (f.flags & FRAME_FLAG_GPU_COMP) != 0 {
            rep.gpu_comp_frames += 1;
        }
        let jank = f.jank_legacy | f.display_jank;
        let is_jank = jank != 0 || is_dropped;
        if is_jank {
            rep.janky_frames += 1;
            consec_jank = consec_jank.saturating_add(1);
            if consec_jank > rep.max_consec_jank {
                rep.max_consec_jank = consec_jank;
            }
        } else {
            consec_jank = 0;
        }
        if (jank & JANK_APP_DEADLINE_MISSED) != 0 {
            rep.app_missed_frames += 1;
        }
        if (jank & (JANK_SF_CPU_DEADLINE_MISSED | JANK_SF_SCHEDULING)) != 0 {
            rep.sf_cpu_missed_frames += 1;
        }
        if (jank & JANK_SF_GPU_DEADLINE_MISSED) != 0 {
            rep.sf_gpu_missed_frames += 1;
        }
        if (jank & JANK_BUFFER_STUFFING) != 0 {
            rep.buffer_stuffing_frames += 1;
        }
        if (jank & JANK_DISPLAY_HAL) != 0 {
            rep.display_mode_jank_frames += 1;
        }

        // Stage durations (act_end - act_start, sf_end - sf_start, sf_gpu - sf_start).
        let app_us = f.act_end_us.saturating_sub(f.act_start_us).max(0) as u32;
        let sf_cpu_us = f.sf_end_us.saturating_sub(f.sf_start_us).max(0) as u32;
        let sf_gpu_us = if f.sf_gpu_us != 0 && f.sf_start_us != 0 {
            f.sf_gpu_us.saturating_sub(f.sf_start_us).max(0) as u32
        } else {
            0
        };
        if app_us > 0 {
            app_hist.record_us(app_us);
        }
        if sf_cpu_us > 0 {
            sf_cpu_hist.record_us(sf_cpu_us);
        }
        if sf_gpu_us > 0 {
            sf_gpu_hist.record_us(sf_gpu_us);
        }

        // Real frame-to-frame interval from monotonic present_ns.
        let mut interval_us = 0u32;
        if prev_present_ns > 0 && f.present_ns > prev_present_ns {
            let dt = ((f.present_ns - prev_present_ns) / 1_000).min(5_000_000) as u32;
            // Ignore idle gaps > 250 ms between interactions so P95 reflects active cadence.
            if dt <= 250_000 {
                interval_us = dt;
                interval_hist.record_us(dt);
                let budget_us = if f.refresh_hz >= 90 { 8_500 } else { 16_800 };
                if prev_interval_us > 0
                    && dt > budget_us * 2
                    && (dt as u64) * 2 > (prev_interval_us as u64) * 3
                {
                    rep.stutter_frames += 1;
                }
                prev_interval_us = dt;
            }
        }
        if f.present_ns > 0 {
            prev_present_ns = f.present_ns;
        }

        // Track top-10 worst frames by score = max(interval_us, app_us, sf_cpu_us + sf_gpu_us).
        let score = interval_us.max(app_us).max(sf_cpu_us.saturating_add(sf_gpu_us));
        if score > 0 {
            let wf = WorstFrame {
                present_ns: f.present_ns,
                interval_us: score,
                uid: f.uid,
                layer_id: f.layer_id,
                app_us: app_us as i32,
                sf_cpu_us: sf_cpu_us as i32,
                sf_gpu_us: sf_gpu_us as i32,
                jank_legacy: jank,
                flags: f.flags,
            };
            insert_worst(&mut rep.worst_frames, &mut rep.worst_count, wf);
        }
    }

    if rep.frames > 0 {
        rep.janky_permille =
            ((rep.janky_frames as u64 * 1000) / rep.frames as u64).min(1000) as u16;
        rep.gpu_comp_permille =
            ((rep.gpu_comp_frames as u64 * 1000) / rep.frames as u64).min(1000) as u16;
    }
    if interval_hist.count > 0 {
        rep.p50_us = interval_hist.percentile_us(500);
        rep.p90_us = interval_hist.percentile_us(900);
        rep.p95_us = interval_hist.percentile_us(950);
        rep.p99_us = interval_hist.percentile_us(990);
        rep.p999_us = interval_hist.percentile_us(999);
        rep.max_us = interval_hist.max_us;
        let avg_us = (interval_hist.sum_us / interval_hist.count).max(1);
        rep.avg_fps_x100 = (100_000_000u64 / avg_us).min(u16::MAX as u64) as u16;
        rep.low1_fps_x100 = interval_hist.low_fps_x100(10);
        rep.low01_fps_x100 = interval_hist.low_fps_x100(1);
    }
    rep.app_p50_us = app_hist.percentile_us(500);
    rep.app_p95_us = app_hist.percentile_us(950);
    rep.sf_cpu_p50_us = sf_cpu_hist.percentile_us(500);
    rep.sf_cpu_p95_us = sf_cpu_hist.percentile_us(950);
    rep.sf_gpu_p50_us = sf_gpu_hist.percentile_us(500);
    rep.sf_gpu_p95_us = sf_gpu_hist.percentile_us(950);

    // ── 2. RenderEngine Blur X-Ray summary ───────────────────────────────────────
    let mut re_cpu_hist = LatencyHist::new();
    let mut re_gpu_hist = LatencyHist::new();
    let mut blur_pass_hist = LatencyHist::new();
    let mut hwc_sum: u64 = 0;
    let mut cli_sum: u64 = 0;
    // Fixed 16-slot frequency table for invalidator_layer_id (0 alloc!).
    let mut inv_ids = [0i32; 16];
    let mut inv_cnts = [0u32; 16];
    let mut inv_used = 0usize;

    for b in blurs {
        rep.blur.blur_frames += 1;
        re_cpu_hist.record_us(b.re_cpu_us);
        if b.re_gpu_us > 0 {
            re_gpu_hist.record_us(b.re_gpu_us);
        }
        if b.blur_pass_gpu_us > 0 {
            blur_pass_hist.record_us(b.blur_pass_gpu_us);
        }
        if b.max_radius > rep.blur.max_radius_seen {
            rep.blur.max_radius_seen = b.max_radius;
        }
        if b.cache_hit != 0 {
            rep.blur.cache_hits += 1;
        } else {
            rep.blur.cache_misses += 1;
            if b.invalidator_layer_id != 0 {
                let mut found = false;
                for i in 0..inv_used {
                    if inv_ids[i] == b.invalidator_layer_id {
                        inv_cnts[i] += 1;
                        found = true;
                        break;
                    }
                }
                if !found && inv_used < inv_ids.len() {
                    inv_ids[inv_used] = b.invalidator_layer_id;
                    inv_cnts[inv_used] = 1;
                    inv_used += 1;
                }
            }
        }
        hwc_sum += b.hwc_device_layers as u64;
        cli_sum += b.client_layers as u64;
        if b.sf_gpu_missed != 0 {
            rep.blur.sf_gpu_missed += 1;
        }
    }
    if rep.blur.blur_frames > 0 {
        let bf = rep.blur.blur_frames as u64;
        rep.blur.re_cpu_p50_us = re_cpu_hist.percentile_us(500);
        rep.blur.re_cpu_p95_us = re_cpu_hist.percentile_us(950);
        rep.blur.re_cpu_max_us = re_cpu_hist.max_us;
        rep.blur.re_gpu_p50_us = re_gpu_hist.percentile_us(500);
        rep.blur.re_gpu_p95_us = re_gpu_hist.percentile_us(950);
        rep.blur.blur_pass_p50_us = blur_pass_hist.percentile_us(500);
        rep.blur.blur_pass_p95_us = blur_pass_hist.percentile_us(950);
        rep.blur.cache_hit_permille =
            ((rep.blur.cache_hits as u64 * 1000) / bf).min(1000) as u16;
        rep.blur.hwc_device_avg_x10 = ((hwc_sum * 10) / bf).min(u16::MAX as u64) as u16;
        rep.blur.client_layers_avg_x10 = ((cli_sum * 10) / bf).min(u16::MAX as u64) as u16;
        let mut best_cnt = 0u32;
        let mut best_id = 0i32;
        for i in 0..inv_used {
            if inv_cnts[i] > best_cnt {
                best_cnt = inv_cnts[i];
                best_id = inv_ids[i];
            }
        }
        rep.blur.top_invalidator_layer_id = best_id;
        rep.blur.top_invalidator_count = best_cnt;
    }

    // ── 3. Scene Diff / Glitch Detector (`--scene`) ──────────────────────────────
    // Track last seen state of up to 32 layers on stack (0 alloc!).
    #[derive(Copy, Clone, Default)]
    struct Tracked {
        id: i32,
        last_ns: i64,
        last_alpha: u16,
        was_zero_alpha: bool,
        had_real_buf: bool,
        blank_frames: u8,
    }
    let mut tracked = [Tracked::default(); 32];
    let mut t_used = 0usize;

    for d in deltas {
        rep.scene.deltas += 1;
        if d.comp_type == 1 {
            rep.scene.idle_client_events += 1;
            rep.scene.last_client_layer_id = d.layer_id;
        }
        let slot = (0..t_used).find(|&i| tracked[i].id == d.layer_id).unwrap_or_else(|| {
            let idx = if t_used < tracked.len() {
                let k = t_used;
                t_used += 1;
                k
            } else {
                (d.layer_id.unsigned_abs() as usize) % tracked.len()
            };
            tracked[idx] = Tracked {
                id: d.layer_id,
                ..Tracked::default()
            };
            idx
        });
        let st = &mut tracked[slot];
        let is_black_or_none = d.alpha_u16 > 0
            && (d.buffer_state == 0 || (d.buffer_state == 1 && (d.solid_argb & 0x00ff_ffff) == 0));
        if is_black_or_none && !st.had_real_buf {
            st.blank_frames = st.blank_frames.saturating_add(1);
        } else if d.buffer_state == 2 {
            if st.blank_frames >= 1 && st.blank_frames <= 5 {
                rep.scene.black_frame_flashes += 1;
                push_scene_anomaly(&mut rep.scene, d, 1);
            }
            st.had_real_buf = true;
            st.blank_frames = 0;
        }
        // Alpha flicker: >0 -> 0 -> >0 within 40 ms (~3-5 frames).
        if d.alpha_u16 == 0 && st.last_alpha > 0 {
            st.was_zero_alpha = true;
        } else if d.alpha_u16 > 0 && st.was_zero_alpha {
            let dt_ns = d.display_frame_ns.saturating_sub(st.last_ns);
            if dt_ns > 0 && dt_ns <= 40_000_000 {
                rep.scene.alpha_bounds_flickers += 1;
                push_scene_anomaly(&mut rep.scene, d, 2);
            }
            st.was_zero_alpha = false;
        }
        st.last_alpha = d.alpha_u16;
        st.last_ns = d.display_frame_ns;
    }

    // ── 4. Energy, Thermal & Context Aggregation ─────────────────────────────────
    if !contexts.is_empty() {
        let mut mw_sum: u64 = 0;
        let mut cpu_sum: u64 = 0;
        let mut gpu_sum: u64 = 0;
        for c in contexts {
            mw_sum += c.power_mw as u64;
            cpu_sum += c.cpu_total_permille as u64;
            gpu_sum += c.gpu_busy_permille as u64;
            if c.cpu_c10 > rep.peak_cpu_c10 {
                rep.peak_cpu_c10 = c.cpu_c10;
            }
            if c.gpu_c10 > rep.peak_gpu_c10 {
                rep.peak_gpu_c10 = c.gpu_c10;
            }
            if c.skin_c10 > rep.peak_skin_c10 {
                rep.peak_skin_c10 = c.skin_c10;
            }
            if c.self_tick_us > rep.self_max_tick_us {
                rep.self_max_tick_us = c.self_tick_us;
            }
        }
        let n = contexts.len() as u64;
        rep.avg_mw = (mw_sum / n) as u32;
        rep.avg_cpu_permille = (cpu_sum / n) as u16;
        rep.avg_gpu_permille = (gpu_sum / n) as u16;
        if rep.avg_fps_x100 > 0 && rep.avg_mw > 0 {
            // mJ/frame * 100 = (mW * 10000) / fps_x100
            rep.mj_per_frame_x100 = ((rep.avg_mw as u64 * 10_000) / rep.avg_fps_x100 as u64) as u32;
        }
    }

    rep
}

fn insert_worst(arr: &mut [WorstFrame; 10], count: &mut u8, item: WorstFrame) {
    let n = *count as usize;
    if n < arr.len() {
        arr[n] = item;
        *count += 1;
    } else if item.interval_us > arr[arr.len() - 1].interval_us {
        arr[arr.len() - 1] = item;
    } else {
        return;
    }
    let m = *count as usize;
    let mut i = m - 1;
    while i > 0 && arr[i].interval_us > arr[i - 1].interval_us {
        arr.swap(i, i - 1);
        i -= 1;
    }
}

fn push_scene_anomaly(s: &mut SceneSummary, d: &LayerDeltaRec, kind: u8) {
    if s.first_anomaly_layer_id == 0 {
        s.first_anomaly_layer_id = d.layer_id;
    }
    let idx = s.anomaly_count as usize;
    if idx < s.anomalies.len() {
        s.anomalies[idx] = SceneAnomaly {
            display_frame_ns: d.display_frame_ns,
            layer_id: d.layer_id,
            name_hash: d.name_hash,
            z: d.z,
            alpha_u16: d.alpha_u16,
            bg_blur_radius: d.bg_blur_radius,
            buffer_state: d.buffer_state,
            comp_type: d.comp_type,
            kind,
        };
        s.anomaly_count += 1;
    }
}

/// Computes an objective A/B regression diff between `base` and `cand`.
pub fn diff_reports(base: &JejakReport, cand: &JejakReport, max_p99_delta_us: i64) -> JejakDiff {
    let d_p50_us = cand.p50_us as i64 - base.p50_us as i64;
    let d_p95_us = cand.p95_us as i64 - base.p95_us as i64;
    let d_p99_us = cand.p99_us as i64 - base.p99_us as i64;
    let d_low1_fps_x100 = cand.low1_fps_x100 as i32 - base.low1_fps_x100 as i32;
    let d_janky_permille = cand.janky_permille as i32 - base.janky_permille as i32;
    let d_gpu_comp_permille = cand.gpu_comp_permille as i32 - base.gpu_comp_permille as i32;
    let d_re_cpu_p95_us = cand.blur.re_cpu_p95_us as i64 - base.blur.re_cpu_p95_us as i64;
    let d_blur_cache_hit_permille =
        cand.blur.cache_hit_permille as i32 - base.blur.cache_hit_permille as i32;
    let d_mj_per_frame_x100 = cand.mj_per_frame_x100 as i64 - base.mj_per_frame_x100 as i64;

    let regression = d_p99_us > max_p99_delta_us
        || d_janky_permille > 20
        || (base.blur.blur_frames > 0 && d_re_cpu_p95_us > 1500);

    JejakDiff {
        d_p50_us,
        d_p95_us,
        d_p99_us,
        d_low1_fps_x100,
        d_janky_permille,
        d_gpu_comp_permille,
        d_re_cpu_p95_us,
        d_blur_cache_hit_permille,
        d_mj_per_frame_x100,
        regression,
    }
}

// ── Zero-alloc streaming JSON emitters for `cmd pantau jejak ...` ────────────────

pub fn emit_report_json(buf: &mut [u8], tag: &[u8], r: &JejakReport) -> usize {
    let mut j = JsonBuf::new(buf);
    j.raw(b"{\"v\":1,\"cmd\":\"jejak_report\"");
    j.kv_str(true, b"tag", tag);
    j.kv_u64(true, b"duration_ms", r.duration_ms as u64);
    j.kv_u64(true, b"target_uid", r.target_uid as u64);
    j.kv_u64(true, b"jjk1_bytes", r.jjk1_bytes as u64);
    j.raw(b",\"pacing\":{");
    j.kv_u64(false, b"frames", r.frames as u64);
    j.kv_u64(true, b"janky_frames", r.janky_frames as u64);
    j.kv_u64(true, b"janky_permille", r.janky_permille as u64);
    j.kv_u64(true, b"dropped_frames", r.dropped_frames as u64);
    j.kv_u64(true, b"stutter_frames", r.stutter_frames as u64);
    j.kv_u64(true, b"max_consec_jank", r.max_consec_jank as u64);
    j.kv_u64(true, b"avg_fps_x100", r.avg_fps_x100 as u64);
    j.kv_u64(true, b"low1_fps_x100", r.low1_fps_x100 as u64);
    j.kv_u64(true, b"low01_fps_x100", r.low01_fps_x100 as u64);
    j.kv_u64(true, b"p50_us", r.p50_us as u64);
    j.kv_u64(true, b"p90_us", r.p90_us as u64);
    j.kv_u64(true, b"p95_us", r.p95_us as u64);
    j.kv_u64(true, b"p99_us", r.p99_us as u64);
    j.kv_u64(true, b"p999_us", r.p999_us as u64);
    j.kv_u64(true, b"max_us", r.max_us as u64);
    j.raw(b"},\"stages\":{");
    j.kv_u64(false, b"app_p50_us", r.app_p50_us as u64);
    j.kv_u64(true, b"app_p95_us", r.app_p95_us as u64);
    j.kv_u64(true, b"sf_cpu_p50_us", r.sf_cpu_p50_us as u64);
    j.kv_u64(true, b"sf_cpu_p95_us", r.sf_cpu_p95_us as u64);
    j.kv_u64(true, b"sf_gpu_p50_us", r.sf_gpu_p50_us as u64);
    j.kv_u64(true, b"sf_gpu_p95_us", r.sf_gpu_p95_us as u64);
    j.kv_u64(true, b"gpu_comp_frames", r.gpu_comp_frames as u64);
    j.kv_u64(true, b"gpu_comp_permille", r.gpu_comp_permille as u64);
    j.kv_u64(true, b"app_missed", r.app_missed_frames as u64);
    j.kv_u64(true, b"sf_cpu_missed", r.sf_cpu_missed_frames as u64);
    j.kv_u64(true, b"sf_gpu_missed", r.sf_gpu_missed_frames as u64);
    j.kv_u64(true, b"buffer_stuffing", r.buffer_stuffing_frames as u64);
    j.raw(b"},\"blur\":{");
    j.kv_u64(false, b"frames", r.blur.blur_frames as u64);
    j.kv_u64(true, b"re_cpu_p50_us", r.blur.re_cpu_p50_us as u64);
    j.kv_u64(true, b"re_cpu_p95_us", r.blur.re_cpu_p95_us as u64);
    j.kv_u64(true, b"re_cpu_max_us", r.blur.re_cpu_max_us as u64);
    j.kv_u64(true, b"re_gpu_p50_us", r.blur.re_gpu_p50_us as u64);
    j.kv_u64(true, b"re_gpu_p95_us", r.blur.re_gpu_p95_us as u64);
    j.kv_u64(true, b"blur_pass_p50_us", r.blur.blur_pass_p50_us as u64);
    j.kv_u64(true, b"blur_pass_p95_us", r.blur.blur_pass_p95_us as u64);
    j.kv_u64(true, b"cache_hits", r.blur.cache_hits as u64);
    j.kv_u64(true, b"cache_misses", r.blur.cache_misses as u64);
    j.kv_u64(true, b"cache_hit_permille", r.blur.cache_hit_permille as u64);
    j.kv_u64(true, b"max_radius", r.blur.max_radius_seen as u64);
    j.kv_i64(true, b"top_invalidator_layer_id", r.blur.top_invalidator_layer_id as i64);
    j.kv_u64(true, b"top_invalidator_count", r.blur.top_invalidator_count as u64);
    j.kv_u64(true, b"hwc_device_avg_x10", r.blur.hwc_device_avg_x10 as u64);
    j.kv_u64(true, b"client_layers_avg_x10", r.blur.client_layers_avg_x10 as u64);
    j.raw(b"},\"scene\":{");
    j.kv_u64(false, b"deltas", r.scene.deltas as u64);
    j.kv_u64(true, b"black_flashes", r.scene.black_frame_flashes as u64);
    j.kv_u64(true, b"flickers", r.scene.alpha_bounds_flickers as u64);
    j.kv_u64(true, b"client_events", r.scene.idle_client_events as u64);
    j.kv_i64(true, b"last_client_layer_id", r.scene.last_client_layer_id as i64);
    j.raw(b"},\"context\":{");
    j.kv_u64(false, b"avg_mw", r.avg_mw as u64);
    j.kv_u64(true, b"mj_per_frame_x100", r.mj_per_frame_x100 as u64);
    j.kv_u64(true, b"avg_cpu_permille", r.avg_cpu_permille as u64);
    j.kv_u64(true, b"avg_gpu_permille", r.avg_gpu_permille as u64);
    j.kv_i64(true, b"peak_cpu_c10", r.peak_cpu_c10 as i64);
    j.kv_i64(true, b"peak_gpu_c10", r.peak_gpu_c10 as i64);
    j.kv_i64(true, b"peak_skin_c10", r.peak_skin_c10 as i64);
    j.kv_u64(true, b"self_max_tick_us", r.self_max_tick_us as u64);
    j.kv_u64(true, b"pantau_drops", r.pantau_drops as u64);
    j.raw(b"},\"worst\":[");
    for i in 0..r.worst_count as usize {
        if i > 0 {
            j.byte(b',');
        }
        let w = &r.worst_frames[i];
        j.byte(b'{');
        j.kv_u64(false, b"us", w.interval_us as u64);
        j.kv_u64(true, b"uid", w.uid as u64);
        j.kv_i64(true, b"layer", w.layer_id as i64);
        j.kv_i64(true, b"app_us", w.app_us as i64);
        j.kv_i64(true, b"sf_us", w.sf_cpu_us as i64);
        j.kv_i64(true, b"sf_gpu_us", w.sf_gpu_us as i64);
        j.kv_u64(true, b"jank", w.jank_legacy as u64);
        j.kv_u64(true, b"flags", w.flags as u64);
        j.byte(b'}');
    }
    j.raw(b"]}\n");
    j.len()
}

pub fn emit_blur_json(buf: &mut [u8], tag: &[u8], r: &JejakReport) -> usize {
    let mut j = JsonBuf::new(buf);
    j.raw(b"{\"v\":1,\"cmd\":\"jejak_blur\"");
    j.kv_str(true, b"tag", tag);
    j.kv_u64(true, b"blur_frames", r.blur.blur_frames as u64);
    j.kv_u64(true, b"re_cpu_p50_us", r.blur.re_cpu_p50_us as u64);
    j.kv_u64(true, b"re_cpu_p95_us", r.blur.re_cpu_p95_us as u64);
    j.kv_u64(true, b"re_cpu_max_us", r.blur.re_cpu_max_us as u64);
    j.kv_u64(true, b"re_gpu_p50_us", r.blur.re_gpu_p50_us as u64);
    j.kv_u64(true, b"re_gpu_p95_us", r.blur.re_gpu_p95_us as u64);
    j.kv_u64(true, b"blur_pass_p50_us", r.blur.blur_pass_p50_us as u64);
    j.kv_u64(true, b"blur_pass_p95_us", r.blur.blur_pass_p95_us as u64);
    j.kv_u64(true, b"cache_hits", r.blur.cache_hits as u64);
    j.kv_u64(true, b"cache_misses", r.blur.cache_misses as u64);
    j.kv_u64(true, b"cache_hit_permille", r.blur.cache_hit_permille as u64);
    j.kv_u64(true, b"max_radius", r.blur.max_radius_seen as u64);
    j.kv_i64(true, b"top_invalidator_layer_id", r.blur.top_invalidator_layer_id as i64);
    j.kv_u64(true, b"top_invalidator_count", r.blur.top_invalidator_count as u64);
    j.kv_u64(true, b"hwc_device_avg_x10", r.blur.hwc_device_avg_x10 as u64);
    j.kv_u64(true, b"client_layers_avg_x10", r.blur.client_layers_avg_x10 as u64);
    j.kv_u64(true, b"sf_gpu_missed", r.blur.sf_gpu_missed as u64);
    j.kv_u64(true, b"mj_per_frame_x100", r.mj_per_frame_x100 as u64);
    j.raw(b"}\n");
    j.len()
}

pub fn emit_scene_json(buf: &mut [u8], tag: &[u8], r: &JejakReport) -> usize {
    let mut j = JsonBuf::new(buf);
    j.raw(b"{\"v\":1,\"cmd\":\"jejak_scene\"");
    j.kv_str(true, b"tag", tag);
    j.kv_u64(true, b"deltas", r.scene.deltas as u64);
    j.kv_u64(true, b"black_flashes", r.scene.black_frame_flashes as u64);
    j.kv_u64(true, b"flickers", r.scene.alpha_bounds_flickers as u64);
    j.kv_u64(true, b"client_events", r.scene.idle_client_events as u64);
    j.kv_i64(true, b"last_client_layer_id", r.scene.last_client_layer_id as i64);
    j.raw(b",\"anomalies\":[");
    for i in 0..r.scene.anomaly_count as usize {
        if i > 0 {
            j.byte(b',');
        }
        let a = &r.scene.anomalies[i];
        j.byte(b'{');
        j.kv_i64(false, b"ns", a.display_frame_ns);
        j.kv_i64(true, b"layer", a.layer_id as i64);
        j.kv_u64(true, b"name_hash", a.name_hash);
        j.kv_i64(true, b"z", a.z as i64);
        j.kv_u64(true, b"alpha_u16", a.alpha_u16 as u64);
        j.kv_u64(true, b"blur_r", a.bg_blur_radius as u64);
        j.kv_u64(true, b"buf_state", a.buffer_state as u64);
        j.kv_u64(true, b"comp", a.comp_type as u64);
        j.kv_u64(true, b"kind", a.kind as u64);
        j.byte(b'}');
    }
    j.raw(b"]}\n");
    j.len()
}

pub fn emit_diff_json(
    buf: &mut [u8],
    base_tag: &[u8],
    cand_tag: &[u8],
    base: &JejakReport,
    cand: &JejakReport,
    d: &JejakDiff,
) -> usize {
    let mut j = JsonBuf::new(buf);
    j.raw(b"{\"v\":1,\"cmd\":\"jejak_diff\"");
    j.kv_str(true, b"base", base_tag);
    j.kv_str(true, b"cand", cand_tag);
    j.kv_bool(true, b"regression", d.regression);
    j.raw(b",\"delta\":{");
    j.kv_i64(false, b"p50_us", d.d_p50_us);
    j.kv_i64(true, b"p95_us", d.d_p95_us);
    j.kv_i64(true, b"p99_us", d.d_p99_us);
    j.kv_i64(true, b"low1_fps_x100", d.d_low1_fps_x100 as i64);
    j.kv_i64(true, b"janky_permille", d.d_janky_permille as i64);
    j.kv_i64(true, b"gpu_comp_permille", d.d_gpu_comp_permille as i64);
    j.kv_i64(true, b"re_cpu_p95_us", d.d_re_cpu_p95_us);
    j.kv_i64(true, b"blur_cache_hit_permille", d.d_blur_cache_hit_permille as i64);
    j.kv_i64(true, b"mj_per_frame_x100", d.d_mj_per_frame_x100);
    j.raw(b"},\"base_summary\":{");
    j.kv_u64(false, b"frames", base.frames as u64);
    j.kv_u64(true, b"p95_us", base.p95_us as u64);
    j.kv_u64(true, b"p99_us", base.p99_us as u64);
    j.kv_u64(true, b"janky_permille", base.janky_permille as u64);
    j.kv_u64(true, b"re_cpu_p95_us", base.blur.re_cpu_p95_us as u64);
    j.kv_u64(true, b"blur_cache_hit_permille", base.blur.cache_hit_permille as u64);
    j.raw(b"},\"cand_summary\":{");
    j.kv_u64(false, b"frames", cand.frames as u64);
    j.kv_u64(true, b"p95_us", cand.p95_us as u64);
    j.kv_u64(true, b"p99_us", cand.p99_us as u64);
    j.kv_u64(true, b"janky_permille", cand.janky_permille as u64);
    j.kv_u64(true, b"re_cpu_p95_us", cand.blur.re_cpu_p95_us as u64);
    j.kv_u64(true, b"blur_cache_hit_permille", cand.blur.cache_hit_permille as u64);
    j.raw(b"}}\n");
    j.len()
}

pub fn emit_diagnose_for_session(buf: &mut [u8], s: &StoredSession) -> usize {
    let mut findings = [Finding {
        id: b"",
        severity: Severity::Low,
        stage: b"",
        impact_frames: 0,
        impact_permille: 0,
        max_us: 0,
        detail_id: 0,
        hint: b"",
    }; 16];
    let n = diagnose(&s.report, &mut findings);
    emit_diagnose_json(buf, s.tag_bytes(), &s.report, &findings[..n])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jejak_store_analyze_diagnose_and_diff() {
        let mut store = JejakStore::new();
        store.start(b"base", u32::MAX, 0b111, 15, 1_000_000_000);

        let mut frames = Vec::new();
        for i in 0..120i64 {
            let mut f = FrameRec::default();
            f.present_ns = 1_000_000_000 + i * 8_333_000 + if i == 50 { 18_000_000 } else { 0 };
            f.uid = 10128;
            f.layer_id = 82;
            f.act_start_us = -6000;
            f.act_end_us = -2000;
            f.sf_start_us = -1800;
            f.sf_end_us = -500;
            f.refresh_hz = 120;
            if i == 50 {
                f.jank_legacy = JANK_APP_DEADLINE_MISSED;
                f.flags = FRAME_FLAG_GPU_COMP;
            }
            frames.push(f);
        }
        let mut blurs = Vec::new();
        for i in 0..20i64 {
            let mut b = BlurRec::default();
            b.present_ns = 1_000_000_000 + i * 8_333_000;
            b.re_cpu_us = 4500;
            b.max_radius = 140;
            b.blur_layers = 1;
            b.cache_hit = if i < 4 { 1 } else { 0 };
            b.invalidator_layer_id = 78;
            blurs.push(b);
        }
        let mut deltas = Vec::new();
        // Inject 1-frame black flash on layer 99
        let mut d0 = LayerDeltaRec::default();
        d0.display_frame_ns = 1_100_000_000;
        d0.layer_id = 99;
        d0.alpha_u16 = 65535;
        d0.buffer_state = 0; // NONE
        let mut d1 = d0;
        d1.display_frame_ns = 1_108_333_000;
        d1.buffer_state = 2; // real buffer
        deltas.push(d0);
        deltas.push(d1);

        store.ingest_raw(&frames, &blurs, &deltas, 0);
        let base_rep = store.stop(2_000_000_000).unwrap().report;
        assert_eq!(base_rep.frames, 120);
        assert_eq!(base_rep.blur.top_invalidator_layer_id, 78);
        assert_eq!(base_rep.blur.cache_hit_permille, 200);
        assert_eq!(base_rep.scene.black_frame_flashes, 1);

        let mut buf = [0u8; 8192];
        let n = emit_diagnose_for_session(&mut buf, store.find(b"base").unwrap());
        let txt = core::str::from_utf8(&buf[..n]).unwrap();
        assert!(txt.contains("BLACK_FRAME_FLASH"), "txt={txt}");
        assert!(txt.contains("BLUR_CACHE_THRASH"), "txt={txt}");
        assert!(txt.contains("BLUR_OVER_BUDGET"), "txt={txt}");

        // Candidate with fixed blur cache & faster RE
        store.start(b"cand", u32::MAX, 0b111, 15, 3_000_000_000);
        for b in &mut blurs {
            b.re_cpu_us = 900;
            b.cache_hit = 1;
        }
        store.ingest_raw(&frames, &blurs, &[], 0);
        let cand_rep = store.stop(4_000_000_000).unwrap().report;
        let diff = diff_reports(&base_rep, &cand_rep, 2000);
        assert!(!diff.regression);
        assert!(diff.d_re_cpu_p95_us < -2000);
        assert_eq!(diff.d_blur_cache_hit_permille, 800);
    }
}
