// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! `#![no_std]` DSPP 3D-LUT & PCC coherence guard for `ColorManagerProxy`.
//!
//! Protects the SDE DSPP commit pipeline against the verified race condition in
//! `odm-lib64/libmi-stc-HW-modulate.so` (`MiStcImpl::threadDimmingLUT` @ 0x118c30
//! and `AssignLut` @ 0x121674 dropping `*(this + 0x388) = 0` while
//! `ProcessModeRenderIntent` @ 0x11b8fc reads it), as well as transient
//! `Clear Ltm PCC config` zeros from `libdpps.so`.

/// Action returned by `yas_stc_guard_eval`.
pub const YAS_STC_ACTION_COMMIT: u8 = 0;
pub const YAS_STC_ACTION_HOLD_LAST_GOOD_LUT: u8 = 1;
pub const YAS_STC_ACTION_REJECT_PCC: u8 = 2;
pub const YAS_STC_ACTION_HOLD_BOTH: u8 = 3;

/// Maximum consecutive frames we will hold the last-good LUT before allowing a genuine
/// intentional disable (e.g., Native/Uncalibrated calibration mode).
pub const YAS_STC_MAX_HOLD_FRAMES: u32 = 4;

#[repr(C)]
#[derive(Copy, Clone, Default)]
pub struct YasStcLutGuard {
    pub last_good_lut_hash: u64,
    pub last_good_mode_key: u64,
    pub held_lut_count: u32,
    pub rejected_pcc_count: u32,
    pub consecutive_missing: u32,
    pub has_valid_lut: u8,
    pub in_calibration_mode: u8,
    pub _pad: [u8; 2],
}

#[repr(C)]
#[derive(Copy, Clone, Default)]
pub struct YasStcFrameObs {
    pub mode_key: u64,
    pub lut_hash: u64,
    pub pcc_r: f32,
    pub pcc_g: f32,
    pub pcc_b: f32,
    pub gamut_present: u8,
    pub gamut_enabled: u8,
    pub pcc_present: u8,
    pub is_native_mode: u8,
}

#[inline]
fn pcc_diag_valid(v: f32) -> bool {
    v.is_finite() && (0.05..=4.0).contains(&v)
}

/// Fast `#![no_std]` FNV-1a 64-bit scalar fallback hash for 3D-LUT payload bytes.
pub fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

/// ARM64 hardware CRC32C 64-bit hash (2-lane 16-byte unrolled `__crc32cd`) for 3D-LUT change
/// detection. Processes 8 bytes per instruction instead of 1 byte per FNV-1a step (~8× faster).
#[cfg(all(target_arch = "aarch64", target_feature = "crc"))]
#[inline]
fn crc32c_64_aarch64(bytes: &[u8]) -> u64 {
    use core::arch::aarch64::{__crc32cb, __crc32cd, __crc32ch, __crc32cw};

    let mut lo: u32 = 0xffff_ffff;
    let mut hi: u32 = 0x9e37_79b9;
    let mut chunks = bytes.chunks_exact(16);

    // SAFETY: `target_feature = "crc"` is guaranteed by the enclosing `#[cfg]`.
    unsafe {
        for chunk in &mut chunks {
            let w0 = u64::from_le_bytes([
                chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7],
            ]);
            let w1 = u64::from_le_bytes([
                chunk[8], chunk[9], chunk[10], chunk[11], chunk[12], chunk[13], chunk[14],
                chunk[15],
            ]);
            lo = __crc32cd(lo, w0);
            hi = __crc32cd(hi, w1);
        }

        let mut rem = chunks.remainder();
        if rem.len() >= 8 {
            let w = u64::from_le_bytes([
                rem[0], rem[1], rem[2], rem[3], rem[4], rem[5], rem[6], rem[7],
            ]);
            lo = __crc32cd(lo, w);
            rem = &rem[8..];
        }
        if rem.len() >= 4 {
            let w = u32::from_le_bytes([rem[0], rem[1], rem[2], rem[3]]);
            hi = __crc32cw(hi, w);
            rem = &rem[4..];
        }
        if rem.len() >= 2 {
            let w = u16::from_le_bytes([rem[0], rem[1]]);
            lo = __crc32ch(lo, w);
            rem = &rem[2..];
        }
        if let Some(&b) = rem.first() {
            hi = __crc32cb(hi, b);
        }

        let len_u64 = bytes.len() as u64;
        lo = __crc32cd(lo, len_u64);
        hi = __crc32cd(hi, len_u64.rotate_left(32));
    }

    let h = ((hi as u64) << 32) | (lo as u64);
    if h == 0 {
        1
    } else {
        h
    }
}

#[inline]
fn hash_lut_bytes(bytes: &[u8]) -> u64 {
    #[cfg(all(target_arch = "aarch64", target_feature = "crc"))]
    {
        crc32c_64_aarch64(bytes)
    }
    #[cfg(not(all(target_arch = "aarch64", target_feature = "crc")))]
    {
        let h = fnv1a_64(bytes);
        if h == 0 {
            1
        } else {
            h
        }
    }
}

impl YasStcLutGuard {
    pub fn init(&mut self) {
        *self = Self::default();
    }

    pub fn set_calibration_mode(&mut self, in_cal: bool) {
        self.in_calibration_mode = u8::from(in_cal);
        if in_cal {
            self.has_valid_lut = 0;
            self.consecutive_missing = 0;
        }
    }

    pub fn eval(&mut self, obs: &YasStcFrameObs) -> u8 {
        if self.in_calibration_mode != 0 || obs.is_native_mode != 0 {
            self.consecutive_missing = 0;
            return YAS_STC_ACTION_COMMIT;
        }

        let mut hold_lut = false;
        let mut reject_pcc = false;

        let lut_ok = obs.gamut_present != 0 && obs.gamut_enabled != 0 && obs.lut_hash != 0;
        if lut_ok {
            self.has_valid_lut = 1;
            self.last_good_lut_hash = obs.lut_hash;
            self.last_good_mode_key = obs.mode_key;
            self.consecutive_missing = 0;
        } else if self.has_valid_lut != 0 && self.consecutive_missing < YAS_STC_MAX_HOLD_FRAMES {
            // Proprietary MiStcImpl returned a transient missing/disabled 3D-LUT
            // (the *(this + 0x388) == 0 race window). Hold the previously committed DSPP LUT
            // instead of flushing an uncalibrated white-flash frame.
            self.consecutive_missing = self.consecutive_missing.saturating_add(1);
            self.held_lut_count = self.held_lut_count.saturating_add(1);
            hold_lut = true;
        } else {
            // Genuine intentional LUT disable (e.g. DisplayFeatureHal HandleACNormal clearing
            // boot expert_wcg_srgb miLut_15) sustained past the transient hold window.
            // Commit the disable and clear `has_valid_lut` so future disabled frames pass cleanly.
            self.has_valid_lut = 0;
            self.consecutive_missing = 0;
        }

        if obs.pcc_present != 0 {
            let pcc_ok =
                pcc_diag_valid(obs.pcc_r) && pcc_diag_valid(obs.pcc_g) && pcc_diag_valid(obs.pcc_b);
            if !pcc_ok {
                self.rejected_pcc_count = self.rejected_pcc_count.saturating_add(1);
                reject_pcc = true;
            }
        }

        match (hold_lut, reject_pcc) {
            (false, false) => YAS_STC_ACTION_COMMIT,
            (true, false) => YAS_STC_ACTION_HOLD_LAST_GOOD_LUT,
            (false, true) => YAS_STC_ACTION_REJECT_PCC,
            (true, true) => YAS_STC_ACTION_HOLD_BOTH,
        }
    }
}

/// Initializes a `YasStcLutGuard`.
///
/// # Safety
/// `guard` must be null (no-op) or a valid writable pointer to `YasStcLutGuard`.
#[no_mangle]
pub unsafe extern "C" fn yas_stc_guard_init(guard: *mut YasStcLutGuard) {
    if guard.is_null() {
        return;
    }
    // SAFETY: checked non-null.
    (*guard).init();
}

/// Sets or clears QDCM calibration bypass mode.
///
/// # Safety
/// `guard` must be null (no-op) or a valid writable pointer to `YasStcLutGuard`.
#[no_mangle]
pub unsafe extern "C" fn yas_stc_guard_set_calibration(
    guard: *mut YasStcLutGuard,
    in_calibration: bool,
) {
    if guard.is_null() {
        return;
    }
    // SAFETY: checked non-null.
    (*guard).set_calibration_mode(in_calibration);
}

/// Computes a 64-bit hash of a raw 3D-LUT payload buffer (0 if null or empty).
/// Uses ARM64 hardware `__crc32cd` when compiled with `+crc`, with scalar FNV-1a fallback.
///
/// # Safety
/// If `data` is non-null, it must be valid for reads of `len` bytes.
#[no_mangle]
pub unsafe extern "C" fn yas_stc_hash_lut(data: *const u8, len: usize) -> u64 {
    if data.is_null() || len == 0 {
        return 0;
    }
    // SAFETY: caller guarantees `data` is readable for `len` bytes.
    let slice = core::slice::from_raw_parts(data, len);
    hash_lut_bytes(slice)
}

/// Evaluates whether the STC DSPP payload returned by `ProcessOps` is coherent or hit
/// the `MiStcImpl` `0x388 == 0` race / invalid PCC clear.
///
/// # Safety
/// `guard` and `obs` must be valid aligned pointers (null safely returns `YAS_STC_ACTION_COMMIT`).
#[no_mangle]
pub unsafe extern "C" fn yas_stc_guard_eval(
    guard: *mut YasStcLutGuard,
    obs: *const YasStcFrameObs,
) -> u8 {
    if guard.is_null() || obs.is_null() {
        return YAS_STC_ACTION_COMMIT;
    }
    // SAFETY: pointers checked non-null; C++ caller enforces layout via static_assert.
    (*guard).eval(&*obs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_transient_missing_lut_is_held_during_race() {
        let mut g = YasStcLutGuard::default();
        g.init();

        let good_hash = fnv1a_64(&[0x11, 0x22, 0x33, 0x44]);

        // Frame 1: valid calibrated 3D-LUT committed
        let a1 = g.eval(&YasStcFrameObs {
            mode_key: 0x09_010d,
            lut_hash: good_hash,
            pcc_r: 1.0,
            pcc_g: 0.98,
            pcc_b: 0.96,
            gamut_present: 1,
            gamut_enabled: 1,
            pcc_present: 1,
            is_native_mode: 0,
        });
        assert_eq!(a1, YAS_STC_ACTION_COMMIT);
        assert_eq!(g.has_valid_lut, 1);

        // Frame 2: MiStcImpl hits *(this + 0x388) == 0 race -> gamut_enabled drops to 0
        let a2 = g.eval(&YasStcFrameObs {
            mode_key: 0x07_010d,
            lut_hash: 0,
            pcc_r: 1.0,
            pcc_g: 0.98,
            pcc_b: 0.96,
            gamut_present: 1,
            gamut_enabled: 0,
            pcc_present: 1,
            is_native_mode: 0,
        });
        assert_eq!(a2, YAS_STC_ACTION_HOLD_LAST_GOOD_LUT);
        assert_eq!(g.held_lut_count, 1);

        // Frame 3: LUT recovers -> commits cleanly and resets consecutive counter
        let a3 = g.eval(&YasStcFrameObs {
            mode_key: 0x07_010d,
            lut_hash: good_hash ^ 0x55,
            pcc_r: 1.0,
            pcc_g: 1.0,
            pcc_b: 1.0,
            gamut_present: 1,
            gamut_enabled: 1,
            pcc_present: 1,
            is_native_mode: 0,
        });
        assert_eq!(a3, YAS_STC_ACTION_COMMIT);
        assert_eq!(g.consecutive_missing, 0);
    }

    #[test]
    fn test_zero_or_nan_pcc_rejected() {
        let mut g = YasStcLutGuard::default();
        g.init();

        let a = g.eval(&YasStcFrameObs {
            mode_key: 0x09_010d,
            lut_hash: 0xdeadbeef,
            pcc_r: 0.0,
            pcc_g: 0.0,
            pcc_b: 0.0,
            gamut_present: 1,
            gamut_enabled: 1,
            pcc_present: 1,
            is_native_mode: 0,
        });
        assert_eq!(a, YAS_STC_ACTION_REJECT_PCC);
        assert_eq!(g.rejected_pcc_count, 1);
    }

    #[test]
    fn test_calibration_and_native_bypass() {
        let mut g = YasStcLutGuard::default();
        g.init();
        g.has_valid_lut = 1;
        g.set_calibration_mode(true);

        let a = g.eval(&YasStcFrameObs {
            mode_key: 0,
            lut_hash: 0,
            pcc_r: 0.0,
            pcc_g: 0.0,
            pcc_b: 0.0,
            gamut_present: 0,
            gamut_enabled: 0,
            pcc_present: 1,
            is_native_mode: 0,
        });
        assert_eq!(a, YAS_STC_ACTION_COMMIT);
    }

    #[test]
    fn test_yas_stc_hash_lut_properties() {
        unsafe {
            assert_eq!(yas_stc_hash_lut(core::ptr::null(), 16), 0);
            assert_eq!(yas_stc_hash_lut([1u8; 4].as_ptr(), 0), 0);
        }

        let mut lut = [0u8; 131];
        for (idx, b) in lut.iter_mut().enumerate() {
            *b = (idx as u8).wrapping_mul(31).wrapping_add(7);
        }
        let h1 = unsafe { yas_stc_hash_lut(lut.as_ptr(), lut.len()) };
        let h2 = unsafe { yas_stc_hash_lut(lut.as_ptr(), lut.len()) };
        assert_ne!(h1, 0);
        assert_eq!(h1, h2);

        for &pos in &[0usize, 15, 64, 130] {
            lut[pos] ^= 0x01;
            let h_mod = unsafe { yas_stc_hash_lut(lut.as_ptr(), lut.len()) };
            assert_ne!(h_mod, h1);
            assert_ne!(h_mod, 0);
            lut[pos] ^= 0x01;
        }
    }
}

// ============================================================================
// Upstream Color-Mode Ping-Pong Debouncer (DISPLAY_P3 <-> SRGB, intent 269)
// + Zero-Alloc Post-Blend DSPP Asset Classifier
// ============================================================================

pub const YAS_COLOR_MODE_SRGB: i32 = 7;
pub const YAS_COLOR_MODE_DISPLAY_P3: i32 = 9;
pub const YAS_RENDER_INTENT_VENDOR_269: i32 = 269;
pub const YAS_DEFAULT_DOWNGRADE_DWELL_MS: u64 = 1500;

pub const YAS_PP_BIT_GAMUT: u32 = 1 << 0;
pub const YAS_PP_BIT_IGC: u32 = 1 << 1;
pub const YAS_PP_BIT_GC: u32 = 1 << 2;
pub const YAS_PP_BIT_PCC: u32 = 1 << 3;
pub const YAS_PP_BIT_PA_6ZONE: u32 = 1 << 4;
pub const YAS_PP_MASK_ALL_LUT: u32 =
    YAS_PP_BIT_GAMUT | YAS_PP_BIT_IGC | YAS_PP_BIT_GC | YAS_PP_BIT_PCC | YAS_PP_BIT_PA_6ZONE;

/// Flat POD state for `yas_color_mode_debounce_eval`. Layout: 32 bytes.
#[repr(C)]
#[derive(Copy, Clone, Default, Debug)]
pub struct YasColorModeDebounce {
    pub pending_since_ms: u64,
    pub dwell_ms: u64,
    pub active_mode: i32,
    pub active_intent: i32,
    pub suppressed_count: u32,
    pub active_hdr: u8,
    pub initialized: u8,
    pub pending_downgrade: u8,
    pub _pad: u8,
}

/// Flat POD input for `yas_color_mode_debounce_eval`. Layout: 24 bytes.
#[repr(C)]
#[derive(Copy, Clone, Default, Debug)]
pub struct YasColorModeDebounceIn {
    pub now_ms: u64,
    pub target_mode: i32,
    pub target_intent: i32,
    pub hdr_present: u8,
    pub force_apply: u8,
    pub _pad: [u8; 6],
}

/// Flat POD output for `yas_color_mode_debounce_eval`. Layout: 4 bytes.
#[repr(C)]
#[derive(Copy, Clone, Default, Debug)]
pub struct YasColorModeDebounceOut {
    /// 1 = proceed to `SetStcColorMode`, 0 = suppress this frame.
    pub apply: u8,
    /// 1 = caller may clear `apply_mode_` (redundant flip back to active mode).
    /// 0 = keep `apply_mode_` pending until dwell expires.
    pub clear_apply_mode: u8,
    /// 1 = this call suppressed a P3->SRGB bounce.
    pub suppressed: u8,
    pub _pad: u8,
}

#[no_mangle]
pub unsafe extern "C" fn yas_color_mode_debounce_init(
    state: *mut YasColorModeDebounce,
    dwell_ms: u64,
) {
    if state.is_null() {
        return;
    }
    // SAFETY: Non-null pointer validated above.
    *state = YasColorModeDebounce {
        pending_since_ms: 0,
        dwell_ms: if dwell_ms == 0 {
            YAS_DEFAULT_DOWNGRADE_DWELL_MS
        } else {
            dwell_ms
        },
        active_mode: 0,
        active_intent: 0,
        suppressed_count: 0,
        active_hdr: 0,
        initialized: 0,
        pending_downgrade: 0,
        _pad: 0,
    };
}

#[inline(always)]
pub fn eval_color_mode_debounce(
    st: &mut YasColorModeDebounce,
    inp: &YasColorModeDebounceIn,
) -> YasColorModeDebounceOut {
    if st.dwell_ms == 0 {
        st.dwell_ms = YAS_DEFAULT_DOWNGRADE_DWELL_MS;
    }

    // First call or explicit force_apply: commit immediately.
    if st.initialized == 0 || inp.force_apply != 0 {
        st.active_mode = inp.target_mode;
        st.active_intent = inp.target_intent;
        st.active_hdr = inp.hdr_present;
        st.initialized = 1;
        st.pending_downgrade = 0;
        st.pending_since_ms = 0;
        return YasColorModeDebounceOut {
            apply: 1,
            clear_apply_mode: 1,
            suppressed: 0,
            _pad: 0,
        };
    }

    // Target matches already-active mode/intent/hdr: cancel any pending downgrade, 0 DSPP writes.
    if inp.target_mode == st.active_mode
        && inp.target_intent == st.active_intent
        && inp.hdr_present == st.active_hdr
    {
        let was_pending = st.pending_downgrade;
        st.pending_downgrade = 0;
        st.pending_since_ms = 0;
        return YasColorModeDebounceOut {
            apply: 0,
            clear_apply_mode: 1,
            suppressed: was_pending,
            _pad: 0,
        };
    }

    // Debounce ONLY DISPLAY_P3(9) -> SRGB(7) SDR downgrade on vendor intent 269.
    // All HDR entries, SRGB->P3 upgrades, or user Settings intent changes apply immediately.
    let is_p3_to_srgb_bounce = st.active_mode == YAS_COLOR_MODE_DISPLAY_P3
        && inp.target_mode == YAS_COLOR_MODE_SRGB
        && inp.target_intent == YAS_RENDER_INTENT_VENDOR_269
        && inp.hdr_present == 0;

    if is_p3_to_srgb_bounce {
        if st.pending_downgrade == 0 {
            st.pending_downgrade = 1;
            st.pending_since_ms = inp.now_ms;
            st.suppressed_count = st.suppressed_count.wrapping_add(1);
            return YasColorModeDebounceOut {
                apply: 0,
                clear_apply_mode: 0,
                suppressed: 1,
                _pad: 0,
            };
        }
        let elapsed = inp.now_ms.saturating_sub(st.pending_since_ms);
        if elapsed < st.dwell_ms {
            st.suppressed_count = st.suppressed_count.wrapping_add(1);
            return YasColorModeDebounceOut {
                apply: 0,
                clear_apply_mode: 0,
                suppressed: 1,
                _pad: 0,
            };
        }
    }

    // Commit transition.
    st.active_mode = inp.target_mode;
    st.active_intent = inp.target_intent;
    st.active_hdr = inp.hdr_present;
    st.pending_downgrade = 0;
    st.pending_since_ms = 0;
    YasColorModeDebounceOut {
        apply: 1,
        clear_apply_mode: 1,
        suppressed: 0,
        _pad: 0,
    }
}

#[no_mangle]
pub unsafe extern "C" fn yas_color_mode_debounce_eval(
    state: *mut YasColorModeDebounce,
    inp: *const YasColorModeDebounceIn,
    out: *mut YasColorModeDebounceOut,
) -> i32 {
    if state.is_null() || inp.is_null() || out.is_null() {
        return 0;
    }
    // SAFETY: Non-null pointers validated above.
    let res = eval_color_mode_debounce(&mut *state, &*inp);
    // SAFETY: Non-null output pointer validated above.
    *out = res;
    1
}

/// Zero-alloc classifier mapping `snapdragoncolor::HwConfigPayload::hw_asset` bytes
/// to a `YAS_PP_BIT_*` bitmask. Only invoked when `skip_asset_mask != 0`.
#[no_mangle]
pub unsafe extern "C" fn yas_stc_classify_asset(ptr: *const u8, len: usize) -> u32 {
    if ptr.is_null() || len == 0 || len > 64 {
        return 0;
    }
    // SAFETY: Caller passes valid `std::string::data()` and `size()`, bounded to <=64 bytes.
    let bytes = core::slice::from_raw_parts(ptr, len);
    match bytes {
        b"PostBlendGamut" => YAS_PP_BIT_GAMUT,
        b"PostBlendInverseGamma" => YAS_PP_BIT_IGC,
        b"PostBlendGamma" => YAS_PP_BIT_GC,
        b"PostBlendPcc" => YAS_PP_BIT_PCC,
        b"PostBlendSixZone" | b"PostBlend6Zone" | b"PostBlendPa" | b"PostBlendPA" => {
            YAS_PP_BIT_PA_6ZONE
        }
        _ => 0,
    }
}

#[cfg(test)]
mod debounce_tests {
    use super::*;

    #[test]
    fn suppresses_500ms_p3_srgb_ping_pong_and_allows_real_downgrade() {
        let mut st = YasColorModeDebounce::default();
        unsafe { yas_color_mode_debounce_init(&mut st, 1500) };

        // Initial P3 commit
        let r0 = eval_color_mode_debounce(
            &mut st,
            &YasColorModeDebounceIn {
                now_ms: 1000,
                target_mode: YAS_COLOR_MODE_DISPLAY_P3,
                target_intent: YAS_RENDER_INTENT_VENDOR_269,
                hdr_present: 0,
                force_apply: 0,
                _pad: [0; 6],
            },
        );
        assert_eq!(r0.apply, 1);

        // 500ms later: SF tries to drop to SRGB -> suppressed, keep pending
        let r1 = eval_color_mode_debounce(
            &mut st,
            &YasColorModeDebounceIn {
                now_ms: 1500,
                target_mode: YAS_COLOR_MODE_SRGB,
                target_intent: YAS_RENDER_INTENT_VENDOR_269,
                hdr_present: 0,
                force_apply: 0,
                _pad: [0; 6],
            },
        );
        assert_eq!(r1.apply, 0);
        assert_eq!(r1.clear_apply_mode, 0);
        assert_eq!(r1.suppressed, 1);

        // 400ms later: SF flips back to P3 -> cancels pending, 0 DSPP writes!
        let r2 = eval_color_mode_debounce(
            &mut st,
            &YasColorModeDebounceIn {
                now_ms: 1900,
                target_mode: YAS_COLOR_MODE_DISPLAY_P3,
                target_intent: YAS_RENDER_INTENT_VENDOR_269,
                hdr_present: 0,
                force_apply: 0,
                _pad: [0; 6],
            },
        );
        assert_eq!(r2.apply, 0);
        assert_eq!(r2.clear_apply_mode, 1);

        // Genuine exit to SRGB: suppressed at t=2000, committed at t=3500 (>=1500ms)
        let r3 = eval_color_mode_debounce(
            &mut st,
            &YasColorModeDebounceIn {
                now_ms: 2000,
                target_mode: YAS_COLOR_MODE_SRGB,
                target_intent: YAS_RENDER_INTENT_VENDOR_269,
                hdr_present: 0,
                force_apply: 0,
                _pad: [0; 6],
            },
        );
        assert_eq!(r3.apply, 0);

        let r4 = eval_color_mode_debounce(
            &mut st,
            &YasColorModeDebounceIn {
                now_ms: 3500,
                target_mode: YAS_COLOR_MODE_SRGB,
                target_intent: YAS_RENDER_INTENT_VENDOR_269,
                hdr_present: 0,
                force_apply: 0,
                _pad: [0; 6],
            },
        );
        assert_eq!(r4.apply, 1);
        assert_eq!(st.active_mode, YAS_COLOR_MODE_SRGB);
    }

    #[test]
    fn classify_assets_and_abi_sizes() {
        assert_eq!(core::mem::size_of::<YasColorModeDebounce>(), 32);
        assert_eq!(core::mem::size_of::<YasColorModeDebounceIn>(), 24);
        assert_eq!(core::mem::size_of::<YasColorModeDebounceOut>(), 4);
        unsafe {
            assert_eq!(
                yas_stc_classify_asset(b"PostBlendGamut".as_ptr(), 14),
                YAS_PP_BIT_GAMUT
            );
            assert_eq!(
                yas_stc_classify_asset(b"PostBlendInverseGamma".as_ptr(), 21),
                YAS_PP_BIT_IGC
            );
            assert_eq!(
                yas_stc_classify_asset(b"PostBlendGamma".as_ptr(), 14),
                YAS_PP_BIT_GC
            );
            assert_eq!(
                yas_stc_classify_asset(b"PostBlendPcc".as_ptr(), 12),
                YAS_PP_BIT_PCC
            );
            assert_eq!(
                yas_stc_classify_asset(b"PostBlendSixZone".as_ptr(), 16),
                YAS_PP_BIT_PA_6ZONE
            );
            assert_eq!(yas_stc_classify_asset(core::ptr::null(), 0), 0);
        }
    }
}
