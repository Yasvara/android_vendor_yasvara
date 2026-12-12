// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Per-route HW-DSP state, Nada-compatible KV parser, and raw QDSP override table.

use crate::onyx_tuning::{
    RouteTuning, NUM_OPT_BANDS, NUM_REG_BANDS, ONYX_HEADPHONE, ONYX_SPEAKER_LANDSCAPE,
    ONYX_SPEAKER_PORTRAIT,
};
use crate::packet::BatchPacketBuilder;
use crate::qdsp::{is_valid_qdsp_param, param};

/// Standard 20-band GEQ center frequencies (Hz) matching Hexagon DAP topology.
pub const GEQ_FREQS: [i32; 20] = [
    47, 141, 234, 328, 469, 656, 844, 1031, 1313, 1688, 2250, 3000, 3750, 4688, 5813, 7125, 9000,
    11250, 13875, 19688,
];

/// Active audio output route.
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Route {
    SpeakerLandscape = 0,
    SpeakerPortrait = 1,
    Headphone = 2,
    Bluetooth = 3,
    Usb = 4,
}

impl Route {
    pub const fn from_u32(v: u32) -> Self {
        match v {
            0 => Self::SpeakerLandscape,
            1 => Self::SpeakerPortrait,
            2 => Self::Headphone,
            3 => Self::Bluetooth,
            4 => Self::Usb,
            _ => Self::SpeakerLandscape,
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::SpeakerLandscape => "speaker_landscape",
            Self::SpeakerPortrait => "speaker_portrait",
            Self::Headphone => "headphone",
            Self::Bluetooth => "bluetooth",
            Self::Usb => "usb",
        }
    }

    pub const fn baseline(self) -> &'static RouteTuning {
        match self {
            Self::SpeakerLandscape => &ONYX_SPEAKER_LANDSCAPE,
            Self::SpeakerPortrait => &ONYX_SPEAKER_PORTRAIT,
            Self::Headphone | Self::Bluetooth | Self::Usb => &ONYX_HEADPHONE,
        }
    }
}

/// Maximum number of raw QDSP parameter overrides stored per engine instance.
pub const MAX_RAW_OVERRIDES: usize = 16;
pub const MAX_RAW_VALS: usize = 32;

#[derive(Clone, Copy)]
pub struct RawOverride {
    pub active: bool,
    pub param_id: u32,
    pub len: u8,
    pub vals: [i32; MAX_RAW_VALS],
}

impl RawOverride {
    const fn empty() -> Self {
        Self {
            active: false,
            param_id: 0,
            len: 0,
            vals: [0; MAX_RAW_VALS],
        }
    }
}

/// High-level operating preset for HW-DSP / NadaDSP cooperation.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Preset {
    /// Full Onyx baseline (speaker calibration + protection + bass/virtualizer, 0% CPU offload).
    Full = 0,
    /// Co-op with NadaDSP (physical speaker calibration & protection only; creative stages off).
    Coop = 1,
    /// Bit-exact passthrough (all HW-DSP stages disabled).
    Flat = 2,
    /// Voice/podcast clarity (calibration + dialogue enhancer + gentle leveler).
    Voice = 3,
    /// Cinema/media (full baseline + dialogue enhancer + volume leveler + virtualizer).
    Cinema = 4,
    /// User-modified custom tuning.
    Custom = 5,
}

impl Preset {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::Coop => "coop",
            Self::Flat => "flat",
            Self::Voice => "voice",
            Self::Cinema => "cinema",
            Self::Custom => "custom",
        }
    }
}

/// Per-route user/Nada DSP overrides layered on top of the static `onyx` baseline.
#[derive(Clone, Copy)]
pub struct RouteProfile {
    pub preset: Preset,
    pub aob_enable: i32,
    pub reg_enable: i32,
    pub mbdrc_enable: i32,
    pub be_enable: i32,
    pub be_boost: i32,
    pub be_cutoff: i32,
    pub be_width: i32,
    pub vb_mode: i32,
    pub vb_overall_gain: i32,
    pub spk_virt_mode: i32,
    pub hp_virt_mode: i32,
    pub de_enable: i32,
    pub de_amount: i32,
    pub dvle_enable: i32,
    pub dvle_amount: i32,
    pub dvme_enable: i32,
    pub geq_enable: i32,
    pub geq_gains: [i32; 20],
    pub pregain: i32,
    pub postgain: i32,
}

impl RouteProfile {

    pub fn apply_preset(&mut self, route: Route, preset: Preset) {
        let base = Self::from_baseline(route);
        match preset {
            Preset::Full => {
                *self = base;
                self.preset = Preset::Full;
            }
            Preset::Coop => {
                // Keep physical speaker calibration & excursion protection; disable creative stages
                // so NadaDSP (CPU) can own EQ/Convolver/MBC/Loudness with zero double-processing.
                *self = base;
                self.preset = Preset::Coop;
                self.be_enable = 0;
                self.vb_mode = 0;
                self.spk_virt_mode = 0;
                self.hp_virt_mode = 0;
                self.de_enable = 0;
                self.de_amount = 0;
                self.dvle_enable = 0;
                self.dvme_enable = 0;
                self.geq_enable = 0;
                self.geq_gains = [0; 20];
                self.pregain = 0;
                self.postgain = 0;
            }
            Preset::Flat => {
                *self = base;
                self.preset = Preset::Flat;
                self.aob_enable = 0;
                self.reg_enable = 0;
                self.mbdrc_enable = 0;
                self.be_enable = 0;
                self.vb_mode = 0;
                self.spk_virt_mode = 0;
                self.hp_virt_mode = 0;
                self.de_enable = 0;
                self.de_amount = 0;
                self.dvle_enable = 0;
                self.dvme_enable = 0;
                self.geq_enable = 0;
                self.geq_gains = [0; 20];
                self.pregain = 0;
                self.postgain = 0;
            }
            Preset::Voice => {
                self.apply_preset(route, Preset::Coop);
                self.preset = Preset::Voice;
                self.de_enable = 1;
                self.de_amount = 8;
                self.dvle_enable = 1;
                self.dvle_amount = 4;
            }
            Preset::Cinema => {
                *self = base;
                self.preset = Preset::Cinema;
                self.de_enable = 1;
                self.de_amount = 6;
                self.dvle_enable = 1;
                self.dvle_amount = 5;
                if matches!(route, Route::SpeakerLandscape | Route::SpeakerPortrait) {
                    self.spk_virt_mode = 2;
                } else {
                    self.hp_virt_mode = 2;
                }
            }
            Preset::Custom => {
                self.preset = Preset::Custom;
            }
        }
    }

    pub const fn from_baseline(route: Route) -> Self {
        let t = route.baseline();
        let is_spk = matches!(route, Route::SpeakerLandscape | Route::SpeakerPortrait);
        Self {
            preset: Preset::Full,
            aob_enable: t.aob_enable,
            reg_enable: t.reg_enable,
            mbdrc_enable: t.mbdrc_enable,
            be_enable: if is_spk { 1 } else { 0 },
            be_boost: t.be_boost,
            be_cutoff: t.be_cutoff,
            be_width: t.be_width,
            vb_mode: if is_spk { t.vb_mode } else { 0 },
            vb_overall_gain: t.vb_overall_gain,
            spk_virt_mode: if is_spk { t.spk_virt_mode } else { 0 },
            hp_virt_mode: 0,
            de_enable: 0,
            de_amount: 0,
            dvle_enable: 0,
            dvle_amount: 4,
            dvme_enable: 0,
            geq_enable: 0,
            geq_gains: [0; 20],
            pregain: 0,
            postgain: 0,
        }
    }
}

/// Complete `#![no_std]` HW-DSP state machine (zero heap allocation).
pub struct HwDspState {
    pub enabled: bool,
    pub route: Route,
    pub volume_q4: i32,
    pub profiles: [RouteProfile; 5],
    pub raw_overrides: [RawOverride; MAX_RAW_OVERRIDES],
    pub revision: u32,
}

impl HwDspState {
    pub const fn new() -> Self {
        Self {
            enabled: true,
            route: Route::SpeakerLandscape,
            volume_q4: 0,
            profiles: [
                RouteProfile::from_baseline(Route::SpeakerLandscape),
                RouteProfile::from_baseline(Route::SpeakerPortrait),
                RouteProfile::from_baseline(Route::Headphone),
                RouteProfile::from_baseline(Route::Bluetooth),
                RouteProfile::from_baseline(Route::Usb),
            ],
            raw_overrides: [RawOverride::empty(); MAX_RAW_OVERRIDES],
            revision: 1,
        }
    }

    #[inline]
    pub fn active_profile(&self) -> &RouteProfile {
        &self.profiles[self.route as usize]
    }

    #[inline]
    pub fn active_profile_mut(&mut self) -> &mut RouteProfile {
        &mut self.profiles[self.route as usize]
    }

    pub fn reset_active_route(&mut self) {
        let r = self.route;
        self.profiles[r as usize] = RouteProfile::from_baseline(r);
        for slot in &mut self.raw_overrides {
            slot.active = false;
        }
        self.revision = self.revision.wrapping_add(1);
    }

    pub fn set_raw_override(&mut self, param_id: u32, vals: &[i32]) -> bool {
        if !is_valid_qdsp_param(param_id) || vals.is_empty() || vals.len() > MAX_RAW_VALS {
            return false;
        }
        // Update existing slot if present.
        for slot in &mut self.raw_overrides {
            if slot.active && slot.param_id == param_id {
                slot.len = vals.len() as u8;
                slot.vals[..vals.len()].copy_from_slice(vals);
                self.active_profile_mut().preset = Preset::Custom;
                self.revision = self.revision.wrapping_add(1);
                return true;
            }
        }
        // Otherwise allocate first free slot.
        for slot in &mut self.raw_overrides {
            if !slot.active {
                slot.active = true;
                slot.param_id = param_id;
                slot.len = vals.len() as u8;
                slot.vals[..vals.len()].copy_from_slice(vals);
                self.active_profile_mut().preset = Preset::Custom;
                self.revision = self.revision.wrapping_add(1);
                return true;
            }
        }
        false
    }

    /// Parses Nada-style semicolon/newline-delimited `key=value` configuration strings.
    /// Returns number of keys applied, or negative value on invalid syntax.
    pub fn apply_kv_str(&mut self, input: &str) -> i32 {
        let mut applied = 0i32;
        for token in input.split(|c| c == ';' || c == '\n' || c == ' ') {
            let tok = token.trim();
            if tok.is_empty() {
                continue;
            }
            if tok == "reset" {
                self.reset_active_route();
                applied += 1;
                continue;
            }
            let Some((key, val)) = tok.split_once('=') else {
                continue;
            };
            let key = key.trim();
            let val = val.trim();
            if self.apply_single_kv(key, val) {
                if !matches!(key, "enable" | "en" | "on" | "route" | "preset" | "mode") {
                    self.active_profile_mut().preset = Preset::Custom;
                }
                applied += 1;
            }
        }
        if applied > 0 {
            self.revision = self.revision.wrapping_add(1);
        }
        applied
    }

    fn apply_single_kv(&mut self, key: &str, val: &str) -> bool {
        match key {
            "enable" | "en" | "on" => {
                if let Some(b) = parse_bool(val) {
                    self.enabled = b;
                    return true;
                }
            }
            "route" => {
                let r = match val {
                    "speaker" | "speaker_landscape" | "spk" => Some(Route::SpeakerLandscape),
                    "speaker_portrait" | "spk_portrait" => Some(Route::SpeakerPortrait),
                    "headphone" | "hp" | "wired" => Some(Route::Headphone),
                    "bluetooth" | "bt" | "a2dp" => Some(Route::Bluetooth),
                    "usb" => Some(Route::Usb),
                    _ => parse_i32(val).map(|n| Route::from_u32(n as u32)),
                };
                if let Some(route) = r {
                    self.route = route;
                    return true;
                }
            }
            "preset" | "mode" => {
                let pr = match val {
                    "full" | "default" | "offload" => Some(Preset::Full),
                    "coop" | "nada" | "cal" | "calibration" => Some(Preset::Coop),
                    "flat" | "pure" | "bypass" => Some(Preset::Flat),
                    "voice" | "podcast" => Some(Preset::Voice),
                    "cinema" | "movie" => Some(Preset::Cinema),
                    _ => None,
                };
                if let Some(preset) = pr {
                    let r = self.route;
                    self.active_profile_mut().apply_preset(r, preset);
                    return true;
                }
            }
            "aoon" | "aob" => {
                if let Some(b) = parse_bool(val) {
                    self.active_profile_mut().aob_enable = b as i32;
                    return true;
                }
            }
            "aron" | "reg" => {
                if let Some(b) = parse_bool(val) {
                    self.active_profile_mut().reg_enable = b as i32;
                    return true;
                }
            }
            "bmde" | "mbdrc" => {
                if let Some(b) = parse_bool(val) {
                    self.active_profile_mut().mbdrc_enable = b as i32;
                    return true;
                }
            }
            "beon" | "bass_en" => {
                if let Some(b) = parse_bool(val) {
                    self.active_profile_mut().be_enable = b as i32;
                    return true;
                }
            }
            "beb" | "bass_boost" => {
                if let Some(v) = parse_i32(val) {
                    self.active_profile_mut().be_boost = v.clamp(0, 384);
                    return true;
                }
            }
            "bef" | "bass_freq" => {
                if let Some(v) = parse_i32(val) {
                    self.active_profile_mut().be_cutoff = v.clamp(20, 2000);
                    return true;
                }
            }
            "bew" | "bass_width" => {
                if let Some(v) = parse_i32(val) {
                    self.active_profile_mut().be_width = v.clamp(2, 64);
                    return true;
                }
            }
            "vbm" | "vbass" => {
                if let Some(v) = parse_i32(val) {
                    self.active_profile_mut().vb_mode = v.clamp(0, 3);
                    return true;
                }
            }
            "vbog" => {
                if let Some(v) = parse_i32(val) {
                    self.active_profile_mut().vb_overall_gain = v.clamp(-480, 0);
                    return true;
                }
            }
            "svm" | "spk_virt" => {
                if let Some(v) = parse_i32(val) {
                    self.active_profile_mut().spk_virt_mode = v.clamp(0, 2);
                    return true;
                }
            }
            "hvm" | "hp_virt" => {
                if let Some(v) = parse_i32(val) {
                    self.active_profile_mut().hp_virt_mode = v.clamp(0, 2);
                    return true;
                }
            }
            "deon" | "dialogue_en" => {
                if let Some(b) = parse_bool(val) {
                    self.active_profile_mut().de_enable = b as i32;
                    return true;
                }
            }
            "dea" | "dialogue" => {
                if let Some(v) = parse_i32(val) {
                    self.active_profile_mut().de_amount = v.clamp(0, 12);
                    return true;
                }
            }
            "dvle" | "leveler_en" => {
                if let Some(b) = parse_bool(val) {
                    self.active_profile_mut().dvle_enable = b as i32;
                    return true;
                }
            }
            "dvla" | "leveler" => {
                if let Some(v) = parse_i32(val) {
                    self.active_profile_mut().dvle_amount = v.clamp(0, 10);
                    return true;
                }
            }
            "dvme" | "vol_modeler" => {
                if let Some(b) = parse_bool(val) {
                    self.active_profile_mut().dvme_enable = b as i32;
                    return true;
                }
            }
            "geon" | "geq_en" => {
                if let Some(b) = parse_bool(val) {
                    self.active_profile_mut().geq_enable = b as i32;
                    return true;
                }
            }
            "geq" => {
                let mut gains = [0i32; 20];
                let mut count = 0usize;
                for part in val.split(',') {
                    if count >= 20 {
                        break;
                    }
                    if let Some(g) = parse_i32(part.trim()) {
                        gains[count] = g.clamp(-576, 576);
                        count += 1;
                    } else {
                        return false;
                    }
                }
                if count > 0 {
                    let p = self.active_profile_mut();
                    p.geq_gains = gains;
                    p.geq_enable = 1;
                    return true;
                }
            }
            "preg" | "pregain" => {
                if let Some(v) = parse_i32(val) {
                    self.active_profile_mut().pregain = v.clamp(-576, 576);
                    return true;
                }
            }
            "pstg" | "postgain" => {
                if let Some(v) = parse_i32(val) {
                    self.active_profile_mut().postgain = v.clamp(-576, 576);
                    return true;
                }
            }
            "raw" => {
                // Format: raw=0x10728:0 or raw=0x108f6:240,240,96,96
                if let Some((id_str, vals_str)) = val.split_once(':') {
                    if let Some(pid) = parse_u32_hex_or_dec(id_str.trim()) {
                        let mut arr = [0i32; MAX_RAW_VALS];
                        let mut n = 0usize;
                        for part in vals_str.split(',') {
                            if n >= MAX_RAW_VALS {
                                break;
                            }
                            if let Some(v) = parse_i32(part.trim()) {
                                arr[n] = v;
                                n += 1;
                            } else {
                                return false;
                            }
                        }
                        if n > 0 {
                            return self.set_raw_override(pid, &arr[..n]);
                        }
                    }
                }
            }
            _ => {}
        }
        false
    }

    /// Serializes the active route's complete acoustic baseline + overrides into `out`.
    /// Returns finalized live batch packet size (`ar_param.size`), or 0 on overflow.
    pub fn build_commit_packet(&self, out: &mut [u8]) -> usize {
        let t = self.route.baseline();
        let p = self.active_profile();
        let mut b = BatchPacketBuilder::new(out);

        // 0. Output mode & stereo downmix matrix (DOM: [processing_mode, ch=2, mix_matrix[24]])
        const STEREO_MIX_MATRIX: [i32; 24] = [
            16384, 0, 0, 16384, 11583, 11583, 8192, 8192,
            16384, 0, 0, 16384, 16384, 0, 0, 16384,
            16384, 0, 0, 16384, 16384, 0, 0, 16384,
        ];
        let dom_mode = match self.route {
            Route::SpeakerLandscape | Route::SpeakerPortrait => match p.spk_virt_mode {
                3 => 15,
                1 | 2 => 10,
                _ => 1,
            },
            Route::Headphone | Route::Bluetooth | Route::Usb => match p.hp_virt_mode {
                2 => 9,
                1 => 8,
                _ => 1,
            },
        };
        let dom_hdr = [dom_mode, 2i32];
        b.push_param_slices(param::DOM, &[&dom_hdr, &STEREO_MIX_MATRIX]);

        // 1. Gain & volume
        b.push_scalar(param::PREG, p.pregain);
        b.push_scalar(param::PSTG, p.postgain);
        b.push_scalar(param::VOL, self.volume_q4);

        // 2. Audio Optimizer (20-band speaker/headphone calibration)
        // Wire layout: [nb_bands=20, ch=2, freq[20], gain_l[20], gain_r[20]]
        b.push_scalar(param::AOON, p.aob_enable);
        if p.aob_enable != 0 {
            let nb = [NUM_OPT_BANDS as i32];
            let ch = [2i32];
            b.push_param_slices(
                param::AOBS,
                &[&nb, &ch, &t.aob_freq, &t.aob_gain_l, &t.aob_gain_r],
            );
        }

        // 3. Audio Regulator (20-band excursion & distortion protection)
        b.push_scalar(param::ARON, p.reg_enable);
        b.push_scalar(param::ARDE, t.reg_spk_dist);
        b.push_scalar(param::AROD, t.reg_overdrive);
        b.push_scalar(param::ARTP, t.reg_timbre);
        b.push_scalar(param::ARDS, t.reg_dist_slope);
        // Wire layout for stereo (ch=2): [ch=2, stress_l, stress_r]
        let arsa_ch = [2i32];
        b.push_param_slices(param::ARSA, &[&arsa_ch, &t.reg_stress[..2]]);
        if p.reg_enable != 0 {
            // Wire layout: [nb_bands=20, freq[20], thresh_lo[20], thresh_hi[20], isolated[20]]
            let nb = [NUM_REG_BANDS as i32];
            b.push_param_slices(
                param::ARBS,
                &[
                    &nb,
                    &t.reg_freq,
                    &t.reg_thresh_lo,
                    &t.reg_thresh_hi,
                    &t.reg_isolated,
                ],
            );
        }

        // 4. Bass Enhancer & Virtual Bass & Bass MBDRC
        b.push_scalar(param::BEON, p.be_enable);
        b.push_scalar(param::BEB, p.be_boost);
        b.push_scalar(param::BEF, p.be_cutoff);
        b.push_scalar(param::BEW, p.be_width);

        b.push_scalar(param::VBM, p.vb_mode);
        b.push_param(param::VBSF, &t.vb_src_freqs);
        b.push_scalar(param::VBOG, p.vb_overall_gain);
        b.push_scalar(param::VBSG, t.vb_slope_gain);
        b.push_param(param::VBHG, &t.vb_subgains);
        b.push_param(param::VBMF, &t.vb_mix_freqs);
        b.push_scalar(param::VBRG, t.vb_rolloff_gain);
        b.push_param(param::VBHM, &t.vb_harmgains);
        b.push_scalar(param::VBBG, t.vb_blend_gain);
        b.push_param(param::VBHB, &t.vb_hybgains);
        b.push_param(param::VBCT, &t.vb_comp);

        b.push_scalar(param::BMDE, p.mbdrc_enable);
        if p.mbdrc_enable != 0 {
            b.push_param(param::BMDT, &t.mbdrc_tuning);
        }

        // 5. Virtualizers & height filter
        b.push_scalar(param::DHFM, t.height_filter_mode);
        b.push_scalar(param::SVM, p.spk_virt_mode);
        b.push_scalar(param::HVM, p.hp_virt_mode);
        b.push_scalar(param::AVSB, t.asv_start_bin);
        b.push_param(param::SVRC, &t.asv_cfg);

        // 6. Dialogue Enhancer, Volume Leveler, Volume Modeler
        b.push_scalar(param::DEON, p.de_enable);
        b.push_scalar(param::DEA, p.de_amount.clamp(0, 12));
        b.push_scalar(param::DVLE, p.dvle_enable);
        b.push_scalar(param::DVLA, p.dvle_amount);
        b.push_scalar(param::DVME, p.dvme_enable);
        b.push_scalar(param::DVMC, t.vol_modeler_cal);

        // 7. 20-band Graphic Equalizer
        b.push_scalar(param::GEON, p.geq_enable);
        if p.geq_enable != 0 {
            let nb = [20i32];
            b.push_param_slices(param::GEBS, &[&nb, &GEQ_FREQS, &p.geq_gains]);
        }

        // 8. Complex EQ flag (disabled because CEQT filter taps are not emitted)
        b.push_scalar(param::CEON, 0);

        // 9. Raw QDSP overrides (applied last so they take precedence)
        for slot in &self.raw_overrides {
            if slot.active && slot.len > 0 {
                b.push_param(slot.param_id, &slot.vals[..slot.len as usize]);
            }
        }

        b.finish()
    }
}

fn parse_bool(s: &str) -> Option<bool> {
    match s {
        "1" | "true" | "on" | "yes" => Some(true),
        "0" | "false" | "off" | "no" => Some(false),
        _ => None,
    }
}

fn parse_i32(s: &str) -> Option<i32> {
    if s.is_empty() {
        return None;
    }
    let bytes = s.as_bytes();
    let (neg, start) = if bytes[0] == b'-' {
        (true, 1)
    } else if bytes[0] == b'+' {
        (false, 1)
    } else {
        (false, 0)
    };
    if start >= bytes.len() {
        return None;
    }
    let mut acc: i64 = 0;
    for &c in &bytes[start..] {
        if !c.is_ascii_digit() {
            return None;
        }
        acc = acc.checked_mul(10)?.checked_add((c - b'0') as i64)?;
        if acc > (i32::MAX as i64) + 1 {
            return None;
        }
    }
    let v = if neg { -acc } else { acc };
    if v < i32::MIN as i64 || v > i32::MAX as i64 {
        None
    } else {
        Some(v as i32)
    }
}

fn parse_u32_hex_or_dec(s: &str) -> Option<u32> {
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        if hex.is_empty() {
            return None;
        }
        let mut acc: u32 = 0;
        for &c in hex.as_bytes() {
            let d = match c {
                b'0'..=b'9' => (c - b'0') as u32,
                b'a'..=b'f' => (c - b'a' + 10) as u32,
                b'A'..=b'F' => (c - b'A' + 10) as u32,
                _ => return None,
            };
            acc = acc.checked_mul(16)?.checked_add(d)?;
        }
        Some(acc)
    } else {
        parse_i32(s).and_then(|v| if v >= 0 { Some(v as u32) } else { None })
    }
}
