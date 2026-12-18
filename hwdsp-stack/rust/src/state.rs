// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Per-route HW-DSP state, Nada-compatible KV parser, and raw QDSP override table.

use crate::onyx_tuning::{
    RouteTuning, NUM_OPT_BANDS, NUM_REG_BANDS, ONYX_HEADPHONE, ONYX_SPEAKER_LANDSCAPE,
    ONYX_SPEAKER_PORTRAIT,
};
use crate::packet::BatchPacketBuilder;
use crate::qdsp::{is_valid_qdsp_param, param};

/// Standard 20-band GEQ/IEQ center frequencies (Hz) matching Hexagon DAP topology.
pub const GEQ_FREQS: [i32; 20] = [
    47, 141, 234, 328, 469, 656, 844, 1031, 1313, 1688, 2250, 3000, 3750, 4688, 5813, 7125, 9000,
    11250, 13875, 19688,
];

/// Stock Balanced 20-band IEQ target curve (Q4 dB, from `odm/etc/dolby/dax-default.xml`).
pub const IEQ_BALANCED_TARGETS: [i32; 20] = [
    157, 167, 218, 218, 203, 188, 192, 192, 205, 213, 218, 209, 193, 159, 134, 97, 71, 22, -90,
    -283,
];

/// Stock Headphone Virtualizer Rendering Configs (from `odm/etc/dolby/dax-default.xml`).
pub const HVRC_DEFAULT: [i32; 8] = [103, 32568, 11164, 5090, 0, 3, 3, 3];
pub const HVRC_DYNAMIC: [i32; 8] = [103, 32603, 9339, 2786, 1, 3, 1, 1];
pub const HVRC_CINEMA: [i32; 8] = [103, 32603, 11305, 5079, 0, 3, 3, 3];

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
    /// Full Onyx baseline (speaker calibration + protection + virtual bass/virtualizer, 0% CPU offload).
    Full = 0,
    /// Co-op with NadaDSP (physical speaker calibration & protection only; creative stages off).
    Coop = 1,
    /// Bit-exact passthrough (all HW-DSP stages disabled).
    Flat = 2,
    /// Voice/podcast clarity (calibration + dialogue enhancer + MI-steered zero-pump leveler).
    Voice = 3,
    /// Cinema/movie (full baseline + dialogue enhancer + zero-pump leveler + virtualizer).
    Cinema = 4,
    /// User-modified custom tuning.
    Custom = 5,
    /// Dolby Dynamic (adaptive MI steering + balanced dialogue + zero-pump leveler).
    Dynamic = 6,
    /// Dolby Music (clean speaker/HP tuning, no dialogue boost, zero-pump leveler).
    Music = 7,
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
            Self::Dynamic => "dynamic",
            Self::Music => "music",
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
    pub dsb: i32,
    pub de_enable: i32,
    pub de_amount: i32,
    pub de_ducking: i32,
    pub dvle_enable: i32,
    pub dvle_amount: i32,
    pub dvli: i32,
    pub dvlo: i32,
    pub dvlc: i32,
    pub dvme_enable: i32,
    pub ie_enable: i32,
    pub ie_amount: i32,
    pub mi_dvle: i32,
    pub mi_ieq: i32,
    pub mi_de: i32,
    pub mi_sc: i32,
    pub mi_av: i32,
    pub mi_vb: i32,
    pub rss_enable: i32,
    pub ceq_enable: i32,
    pub geq_enable: i32,
    pub geq_gains: [i32; 20],
    pub pregain: i32,
    pub postgain: i32,
}

impl RouteProfile {
    pub fn apply_preset(&mut self, route: Route, preset: Preset) {
        let base = Self::from_baseline(route);
        let is_spk = matches!(route, Route::SpeakerLandscape | Route::SpeakerPortrait);
        match preset {
            Preset::Full => {
                *self = base;
                self.preset = Preset::Full;
            }
            Preset::Dynamic => {
                *self = base;
                self.preset = Preset::Dynamic;
                self.de_enable = 1;
                self.de_amount = if is_spk { 6 } else { 1 };
                self.de_ducking = 0;
                self.dvle_enable = 1;
                self.dvle_amount = 0;
                self.dvli = -256;
                self.dvlo = -256;
                self.dvlc = 0;
                self.mi_dvle = 1;
                self.mi_ieq = 1;
                self.mi_de = 1;
                self.mi_sc = 1;
                self.mi_av = 1;
                self.mi_vb = 0;
                self.dsb = if is_spk { 0 } else { 96 };
                if !is_spk {
                    self.hp_virt_mode = 2;
                }
            }
            Preset::Music => {
                *self = base;
                self.preset = Preset::Music;
                self.de_enable = 0;
                self.de_amount = 0;
                self.de_ducking = 0;
                self.dvle_enable = if is_spk { 1 } else { 0 };
                self.dvle_amount = 0;
                self.dvli = -256;
                self.dvlo = -256;
                self.dvlc = 0;
                self.ie_amount = if is_spk { 9 } else { 8 };
                self.dsb = 0;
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
                self.dsb = 0;
                self.de_enable = 0;
                self.de_amount = 0;
                self.de_ducking = 0;
                self.dvle_enable = 0;
                self.dvle_amount = 0;
                self.dvli = -256;
                self.dvlo = -256;
                self.dvlc = 0;
                self.dvme_enable = 0;
                self.ie_enable = 0;
                self.mi_dvle = 0;
                self.mi_ieq = 0;
                self.mi_de = 0;
                self.mi_sc = 0;
                self.mi_av = 0;
                self.mi_vb = 0;
                self.rss_enable = 0;
                self.ceq_enable = 0;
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
                self.dsb = 0;
                self.de_enable = 0;
                self.de_amount = 0;
                self.de_ducking = 0;
                self.dvle_enable = 0;
                self.dvle_amount = 0;
                self.dvli = -256;
                self.dvlo = -256;
                self.dvlc = 0;
                self.dvme_enable = 0;
                self.ie_enable = 0;
                self.mi_dvle = 0;
                self.mi_ieq = 0;
                self.mi_de = 0;
                self.mi_sc = 0;
                self.mi_av = 0;
                self.mi_vb = 0;
                self.rss_enable = 0;
                self.ceq_enable = 0;
                self.geq_enable = 0;
                self.geq_gains = [0; 20];
                self.pregain = 0;
                self.postgain = 0;
            }
            Preset::Voice => {
                // Zero-pump voice clarity: dvli=-256, dvlo=-256, dvlc=0, dvla=0 with MI steering.
                self.apply_preset(route, Preset::Coop);
                self.preset = Preset::Voice;
                self.de_enable = 1;
                self.de_amount = if is_spk { 9 } else { 6 };
                self.de_ducking = 0;
                self.dvle_enable = 1;
                self.dvle_amount = 0;
                self.dvli = -256;
                self.dvlo = -256;
                self.dvlc = 0;
                self.mi_dvle = 1;
                self.mi_de = 1;
            }
            Preset::Cinema => {
                // Zero-pump cinema/movie: dvli=-256, dvlo=-256, dvlc=0, dvla=0 with MI dialogue steering.
                *self = base;
                self.preset = Preset::Cinema;
                self.de_enable = 1;
                self.de_amount = if is_spk { 8 } else { 3 };
                self.de_ducking = 0;
                self.dvle_enable = 1;
                self.dvle_amount = 0;
                self.dvli = -256;
                self.dvlo = -256;
                self.dvlc = 0;
                self.mi_dvle = 1;
                self.mi_de = if is_spk { 1 } else { 0 };
                self.dsb = if is_spk { 0 } else { 40 };
                if is_spk {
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
            // Stock odm/etc/dolby/dax-default.xml sets bass-enhancer-enable="false" across all profiles.
            be_enable: 0,
            be_boost: t.be_boost,
            be_cutoff: t.be_cutoff,
            be_width: t.be_width,
            vb_mode: if is_spk { t.vb_mode } else { 0 },
            vb_overall_gain: t.vb_overall_gain,
            spk_virt_mode: if is_spk { t.spk_virt_mode } else { 0 },
            hp_virt_mode: 0,
            dsb: 0,
            de_enable: 0,
            de_amount: 0,
            de_ducking: 0,
            dvle_enable: 0,
            dvle_amount: 0,
            dvli: -256,
            dvlo: -256,
            dvlc: 0,
            dvme_enable: 0,
            ie_enable: 0,
            ie_amount: 6,
            mi_dvle: 0,
            mi_ieq: 0,
            mi_de: 0,
            mi_sc: 0,
            mi_av: 0,
            mi_vb: 0,
            rss_enable: 0,
            ceq_enable: 0,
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
    pub last_commit_hash: u32,
    pub has_committed: bool,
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
            last_commit_hash: 0,
            has_committed: false,
        }
    }

    /// Computes a CRC-32C fingerprint of all commit-relevant DSP state using ARM64 HW
    /// `__crc32cd` when compiled for `aarch64` with `+crc`, falling back to identical
    /// Castagnoli CRC-32C software math on other architectures.
    pub fn state_fingerprint(&self) -> u32 {
        let p = self.active_profile();
        let mut crc: u32 = 0xFFFF_FFFF;
        crc = crc32c_pair(crc, self.route as i32, self.volume_q4);
        crc = crc32c_pair(crc, p.preset as i32, p.aob_enable);
        crc = crc32c_pair(crc, p.reg_enable, p.mbdrc_enable);
        crc = crc32c_pair(crc, p.be_enable, p.be_boost);
        crc = crc32c_pair(crc, p.be_cutoff, p.be_width);
        crc = crc32c_pair(crc, p.vb_mode, p.vb_overall_gain);
        crc = crc32c_pair(crc, p.spk_virt_mode, p.hp_virt_mode);
        crc = crc32c_pair(crc, p.dsb, p.de_enable);
        crc = crc32c_pair(crc, p.de_amount, p.de_ducking);
        crc = crc32c_pair(crc, p.dvle_enable, p.dvle_amount);
        crc = crc32c_pair(crc, p.dvli, p.dvlo);
        crc = crc32c_pair(crc, p.dvlc, p.dvme_enable);
        crc = crc32c_pair(crc, p.ie_enable, p.ie_amount);
        crc = crc32c_pair(crc, p.mi_dvle, p.mi_ieq);
        crc = crc32c_pair(crc, p.mi_de, p.mi_sc);
        crc = crc32c_pair(crc, p.mi_av, p.mi_vb);
        crc = crc32c_pair(crc, p.rss_enable, p.ceq_enable);
        crc = crc32c_pair(crc, p.geq_enable, p.pregain);
        crc = crc32c_pair(crc, p.postgain, 0);
        if p.geq_enable != 0 {
            let mut i = 0;
            while i < 20 {
                crc = crc32c_pair(crc, p.geq_gains[i], p.geq_gains[i + 1]);
                i += 2;
            }
        }
        for slot in &self.raw_overrides {
            if slot.active && slot.len > 0 {
                crc = crc32c_pair(crc, slot.param_id as i32, slot.len as i32);
                let len = (slot.len as usize).min(MAX_RAW_VALS);
                let mut i = 0;
                while i + 1 < len {
                    crc = crc32c_pair(crc, slot.vals[i], slot.vals[i + 1]);
                    i += 2;
                }
                if i < len {
                    crc = crc32c_pair(crc, slot.vals[i], 0);
                }
            }
        }
        !crc
    }

    /// Returns true if the current commit-relevant state differs from the last committed hash.
    #[inline]
    pub fn is_commit_needed(&self) -> bool {
        !self.has_committed || self.state_fingerprint() != self.last_commit_hash
    }

    /// Records the current state fingerprint as committed.
    #[inline]
    pub fn mark_committed(&mut self) {
        self.last_commit_hash = self.state_fingerprint();
        self.has_committed = true;
    }

    /// Serializes a commit packet only if the state fingerprint changed since the last commit.
    /// Returns 0 when skipped (state unchanged) or on buffer overflow.
    pub fn build_commit_packet_if_dirty(&mut self, out: &mut [u8]) -> usize {
        let fp = self.state_fingerprint();
        if self.has_committed && fp == self.last_commit_hash {
            return 0;
        }
        let n = self.build_commit_packet(out);
        if n > 0 {
            self.last_commit_hash = fp;
            self.has_committed = true;
        }
        n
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
                let pr = if val.eq_ignore_ascii_case("full")
                    || val.eq_ignore_ascii_case("default")
                    || val.eq_ignore_ascii_case("offload")
                {
                    Some(Preset::Full)
                } else if val.eq_ignore_ascii_case("dynamic") {
                    Some(Preset::Dynamic)
                } else if val.eq_ignore_ascii_case("movie") || val.eq_ignore_ascii_case("cinema") {
                    Some(Preset::Cinema)
                } else if val.eq_ignore_ascii_case("music") {
                    Some(Preset::Music)
                } else if val.eq_ignore_ascii_case("voice") || val.eq_ignore_ascii_case("podcast") {
                    Some(Preset::Voice)
                } else if val.eq_ignore_ascii_case("custom") {
                    Some(Preset::Custom)
                } else if val.eq_ignore_ascii_case("coop")
                    || val.eq_ignore_ascii_case("nada")
                    || val.eq_ignore_ascii_case("cal")
                    || val.eq_ignore_ascii_case("calibration")
                {
                    Some(Preset::Coop)
                } else if val.eq_ignore_ascii_case("flat")
                    || val.eq_ignore_ascii_case("pure")
                    || val.eq_ignore_ascii_case("bypass")
                {
                    Some(Preset::Flat)
                } else {
                    None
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
            "vbon" => {
                if let Some(b) = parse_bool(val) {
                    let default_mode = self.route.baseline().vb_mode;
                    let on_mode = if default_mode > 0 { default_mode } else { 3 };
                    self.active_profile_mut().vb_mode = if b { on_mode } else { 0 };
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
            "svon" => {
                if let Some(b) = parse_bool(val) {
                    let default_mode = self.route.baseline().spk_virt_mode;
                    let on_mode = if default_mode > 0 { default_mode } else { 2 };
                    self.active_profile_mut().spk_virt_mode = if b { on_mode } else { 0 };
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
            "dsb" | "surround_boost" => {
                if let Some(v) = parse_i32(val) {
                    self.active_profile_mut().dsb = v.clamp(0, 96);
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
            "ded" | "dialogue_ducking" => {
                if let Some(v) = parse_i32(val) {
                    self.active_profile_mut().de_ducking = v.clamp(0, 16);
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
            "dvli" => {
                if let Some(v) = parse_i32(val) {
                    self.active_profile_mut().dvli = v.clamp(-640, 0);
                    return true;
                }
            }
            "dvlo" => {
                if let Some(v) = parse_i32(val) {
                    self.active_profile_mut().dvlo = v.clamp(-640, 0);
                    return true;
                }
            }
            "dvlc" => {
                if let Some(b) = parse_bool(val) {
                    self.active_profile_mut().dvlc = b as i32;
                    return true;
                }
            }
            "dvme" | "vol_modeler" => {
                if let Some(b) = parse_bool(val) {
                    self.active_profile_mut().dvme_enable = b as i32;
                    return true;
                }
            }
            "ieon" | "ieq_en" => {
                if let Some(b) = parse_bool(val) {
                    self.active_profile_mut().ie_enable = b as i32;
                    return true;
                }
            }
            "iea" | "ieq_amount" => {
                if let Some(v) = parse_i32(val) {
                    self.active_profile_mut().ie_amount = v.clamp(0, 16);
                    return true;
                }
            }
            "mi" => {
                if let Some(b) = parse_bool(val) {
                    let v = b as i32;
                    let p = self.active_profile_mut();
                    p.mi_dvle = v;
                    p.mi_ieq = v;
                    p.mi_de = v;
                    p.mi_sc = v;
                    p.mi_av = v;
                    return true;
                }
            }
            "mdle" => {
                if let Some(b) = parse_bool(val) {
                    self.active_profile_mut().mi_dvle = b as i32;
                    return true;
                }
            }
            "miee" => {
                if let Some(b) = parse_bool(val) {
                    self.active_profile_mut().mi_ieq = b as i32;
                    return true;
                }
            }
            "mdee" => {
                if let Some(b) = parse_bool(val) {
                    self.active_profile_mut().mi_de = b as i32;
                    return true;
                }
            }
            "msce" => {
                if let Some(b) = parse_bool(val) {
                    self.active_profile_mut().mi_sc = b as i32;
                    return true;
                }
            }
            "mave" => {
                if let Some(b) = parse_bool(val) {
                    self.active_profile_mut().mi_av = b as i32;
                    return true;
                }
            }
            "mvbe" => {
                if let Some(b) = parse_bool(val) {
                    self.active_profile_mut().mi_vb = b as i32;
                    return true;
                }
            }
            "rsse" => {
                if let Some(b) = parse_bool(val) {
                    self.active_profile_mut().rss_enable = b as i32;
                    return true;
                }
            }
            "ceon" => {
                if let Some(b) = parse_bool(val) {
                    self.active_profile_mut().ceq_enable = b as i32;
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

        // 5. Virtualizers, surround boost & height filter
        b.push_scalar(param::DHFM, t.height_filter_mode);
        b.push_scalar(param::SVM, p.spk_virt_mode);
        b.push_scalar(param::HVM, p.hp_virt_mode);
        b.push_scalar(param::DSB, p.dsb.clamp(0, 96));
        b.push_scalar(param::AVSB, t.asv_start_bin);
        b.push_param(param::SVRC, &t.asv_cfg);
        let hvrc = match p.preset {
            Preset::Dynamic => &HVRC_DYNAMIC,
            Preset::Cinema => &HVRC_CINEMA,
            _ => &HVRC_DEFAULT,
        };
        b.push_param(param::HVRC, hvrc);

        // 6. Dialogue Enhancer, Volume Leveler, Volume Modeler
        b.push_scalar(param::DEON, p.de_enable);
        b.push_scalar(param::DEA, p.de_amount.clamp(0, 12));
        b.push_scalar(param::DED, p.de_ducking.clamp(0, 16));
        b.push_scalar(param::DVLE, p.dvle_enable);
        b.push_scalar(param::DVLA, p.dvle_amount.clamp(0, 10));
        b.push_scalar(param::DVLI, p.dvli.clamp(-640, 0));
        b.push_scalar(param::DVLO, p.dvlo.clamp(-640, 0));
        b.push_scalar(param::DVLC, p.dvlc);
        b.push_scalar(param::DVME, p.dvme_enable);
        b.push_scalar(param::DVMC, t.vol_modeler_cal);

        // 7. Intelligent Equalizer (IEQ), Media Intelligence (MI), Sibilance Suppressor
        b.push_scalar(param::IEON, p.ie_enable);
        b.push_scalar(param::IEA, p.ie_amount.clamp(0, 16));
        if p.ie_enable != 0 {
            let nb = [20i32];
            b.push_param_slices(param::IEBS, &[&nb, &GEQ_FREQS, &IEQ_BALANCED_TARGETS]);
        }
        b.push_scalar(param::MDLE, p.mi_dvle);
        b.push_scalar(param::MIEE, p.mi_ieq);
        b.push_scalar(param::MDEE, p.mi_de);
        b.push_scalar(param::MSCE, p.mi_sc);
        b.push_scalar(param::MAVE, p.mi_av);
        b.push_scalar(param::MVBE, p.mi_vb);
        b.push_scalar(param::RSSE, p.rss_enable);

        // 8. 20-band Graphic Equalizer
        b.push_scalar(param::GEON, p.geq_enable);
        if p.geq_enable != 0 {
            let nb = [20i32];
            b.push_param_slices(param::GEBS, &[&nb, &GEQ_FREQS, &p.geq_gains]);
        }

        // 9. Complex EQ flag (default 0 because CEQT filter taps are not emitted unless overridden)
        b.push_scalar(param::CEON, p.ceq_enable);

        // 10. Raw QDSP overrides (applied last so they take precedence)
        for slot in &self.raw_overrides {
            if slot.active && slot.len > 0 {
                b.push_param(slot.param_id, &slot.vals[..slot.len as usize]);
            }
        }

        b.finish()
    }
}

#[inline]
fn crc32c_u64(crc: u32, val: u64) -> u32 {
    #[cfg(all(target_arch = "aarch64", target_feature = "crc"))]
    {
        // SAFETY: guarded by `target_arch = "aarch64"` and `target_feature = "crc"`.
        unsafe { core::arch::aarch64::__crc32cd(crc, val) }
    }
    #[cfg(not(all(target_arch = "aarch64", target_feature = "crc")))]
    {
        // Castagnoli (CRC-32C, 0x82F63B78) software fallback matching ARM64 `__crc32cd`.
        let mut c = crc;
        let mut v = val;
        let mut i = 0;
        while i < 8 {
            c ^= (v & 0xFF) as u32;
            let mut b = 0;
            while b < 8 {
                let mask = (c & 1).wrapping_neg();
                c = (c >> 1) ^ (0x82F6_3B78 & mask);
                b += 1;
            }
            v >>= 8;
            i += 1;
        }
        c
    }
}

#[inline]
fn crc32c_pair(crc: u32, lo: i32, hi: i32) -> u32 {
    let packed = (lo as u32 as u64) | ((hi as u32 as u64) << 32);
    crc32c_u64(crc, packed)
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
