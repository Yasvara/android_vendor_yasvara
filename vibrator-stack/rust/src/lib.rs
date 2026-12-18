// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Yasvara Spec 0 `#![no_std]` Rust core for the SM8735 (`onyx` / POCO F7)
//! `sih688x` Vibrator & Haptics HAL (`vendor.yasvara.vibrator-service`).
//!
//! Zero heap allocations, strictly 0 SVE/SVE2, 0 runtime `getauxval`,
//! ARM64 NEON DSP + Hardware CRC32C.

#![cfg_attr(not(test), no_std)]

pub mod bank;
pub mod coil;
pub mod math;
pub mod sih688x;
pub mod simd;
pub mod synth;

use core::slice;

use crate::bank::TextureBank;
use crate::coil::CoilModel;
use crate::sih688x::{
    amplitude_to_ff_gain, hash_effect_key, parse_boost_volts, parse_f0_tenths,
    ram_id_for_primitive, scale_to_ff_magnitude, strength_to_ff_magnitude, strength_to_scale,
    EffectDurationCache, PRIM_RESKIN_COUNT, SIH_BUF_DATA,
};
use crate::simd::{crc32c, quantize_f32_to_i8, scale_clamp_f32, sum_squares_f32};
use crate::synth::{
    primitive_duration_ms, ComposeStep, CompositionCursor, FollowState, HentakHitDetector,
    RingWatch, FOLLOW_CHUNK_SAMPLES,
};

#[cfg(feature = "standalone")]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo<'_>) -> ! {
    loop {
        core::hint::spin_loop();
    }
}

/// Complete zero-heap DSP context owned by the C++ service (1 static instance).
pub struct YasVibContext {
    pub bank: TextureBank,
    pub coil: CoilModel,
    pub cache: EffectDurationCache,
    pub f0_hz: f32,
}

impl YasVibContext {
    pub const fn new() -> Self {
        Self {
            bank: TextureBank::empty(),
            coil: CoilModel::new(9.2, 0),
            cache: EffectDurationCache::new(),
            f0_hz: 170.0,
        }
    }
}

struct SpinMutex<T> {
    locked: core::sync::atomic::AtomicBool,
    data: core::cell::UnsafeCell<T>,
}

unsafe impl<T: Send> Sync for SpinMutex<T> {}

impl<T> SpinMutex<T> {
    const fn new(val: T) -> Self {
        Self {
            locked: core::sync::atomic::AtomicBool::new(false),
            data: core::cell::UnsafeCell::new(val),
        }
    }

    #[inline]
    fn lock(&self) -> SpinGuard<'_, T> {
        use core::sync::atomic::Ordering;
        while self
            .locked
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            while self.locked.load(Ordering::Relaxed) {
                core::hint::spin_loop();
            }
        }
        SpinGuard { mutex: self }
    }
}

struct SpinGuard<'a, T> {
    mutex: &'a SpinMutex<T>,
}

impl<T> core::ops::Deref for SpinGuard<'_, T> {
    type Target = T;
    #[inline]
    fn deref(&self) -> &T {
        unsafe { &*self.mutex.data.get() }
    }
}

impl<T> core::ops::DerefMut for SpinGuard<'_, T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut T {
        unsafe { &mut *self.mutex.data.get() }
    }
}

impl<T> Drop for SpinGuard<'_, T> {
    #[inline]
    fn drop(&mut self) {
        self.mutex
            .locked
            .store(false, core::sync::atomic::Ordering::Release);
    }
}

static GLOBAL_CTX: SpinMutex<YasVibContext> = SpinMutex::new(YasVibContext::new());

#[inline]
unsafe fn slice_u8<'a>(ptr: *const u8, len: usize) -> &'a [u8] {
    if ptr.is_null() || len == 0 {
        &[]
    } else {
        slice::from_raw_parts(ptr, len)
    }
}

// ---------------------------------------------------------------------------
// FFI exports
// ---------------------------------------------------------------------------

#[no_mangle]
pub unsafe extern "C" fn yas_vib_init(f0_tenths: u32, boost_raw: *const u8, boost_len: usize, now_ns: i64) {
    let mut ctx = GLOBAL_CTX.lock();
    ctx.f0_hz = parse_f0_tenths(f0_tenths);
    let boost_v = parse_boost_volts(slice_u8(boost_raw, boost_len));
    ctx.coil = CoilModel::new(boost_v, now_ns);
    ctx.cache.invalidate();
}

#[no_mangle]
pub unsafe extern "C" fn yas_vib_get_f0() -> f32 {
    GLOBAL_CTX.lock().f0_hz
}

#[no_mangle]
pub unsafe extern "C" fn yas_vib_get_boost_volts() -> f32 {
    GLOBAL_CTX.lock().coil.boost_volts
}

#[no_mangle]
pub unsafe extern "C" fn yas_vib_load_bank(data: *const u8, len: usize) -> i32 {
    let mut ctx = GLOBAL_CTX.lock();
    ctx.cache.invalidate();
    ctx.bank.parse_into(slice_u8(data, len)) as i32
}

#[no_mangle]
pub unsafe extern "C" fn yas_vib_bank_count() -> i32 {
    GLOBAL_CTX.lock().bank.count() as i32
}

#[no_mangle]
pub unsafe extern "C" fn yas_vib_bank_crc32c() -> u32 {
    GLOBAL_CTX.lock().bank.crc32c_digest
}

#[no_mangle]
pub unsafe extern "C" fn yas_vib_bank_duration_ms(wave: i32) -> i32 {
    GLOBAL_CTX.lock().bank.duration_ms(wave)
}

#[no_mangle]
pub unsafe extern "C" fn yas_vib_coil_rise_c(now_ns: i64) -> f32 {
    GLOBAL_CTX.lock().coil.rise_c(now_ns)
}

#[no_mangle]
pub unsafe extern "C" fn yas_vib_coil_boost_keep(now_ns: i64) -> f32 {
    GLOBAL_CTX.lock().coil.boost_keep(now_ns)
}

#[no_mangle]
pub extern "C" fn yas_vib_strength_to_ff_mag(strength: i32) -> i32 {
    strength_to_ff_magnitude(strength)
}

#[no_mangle]
pub extern "C" fn yas_vib_strength_to_scale(strength: i32) -> f32 {
    strength_to_scale(strength)
}

#[no_mangle]
pub extern "C" fn yas_vib_amplitude_to_ff_gain(amplitude: f32) -> i16 {
    amplitude_to_ff_gain(amplitude)
}

#[no_mangle]
pub extern "C" fn yas_vib_scale_to_ff_mag(scale: f32) -> i16 {
    scale_to_ff_magnitude(scale)
}

#[no_mangle]
pub unsafe extern "C" fn yas_vib_ram_id_for_primitive(
    primitive: i32,
    reskin: *const i32,
) -> i32 {
    let arr = if reskin.is_null() {
        [0i32; PRIM_RESKIN_COUNT]
    } else {
        *(reskin as *const [i32; PRIM_RESKIN_COUNT])
    };
    ram_id_for_primitive(primitive, &arr)
}

#[no_mangle]
pub unsafe extern "C" fn yas_vib_primitive_duration_ms(
    primitive: i32,
    reskin: *const i32,
    boost: f32,
    now_ns: i64,
) -> i32 {
    let mut ctx = GLOBAL_CTX.lock();
    let arr = if reskin.is_null() {
        [0i32; PRIM_RESKIN_COUNT]
    } else {
        *(reskin as *const [i32; PRIM_RESKIN_COUNT])
    };
    let eff_boost = if boost > 0.0 {
        boost * ctx.coil.boost_keep(now_ns)
    } else {
        0.0
    };
    let boost_q8 = (math::clamp_f32(eff_boost, 0.0, 1.0) * 255.0) as u8;
    let reskin_val = if primitive > 0 && (primitive as usize) < PRIM_RESKIN_COUNT {
        arr[primitive as usize]
    } else {
        0
    };
    let f0_tenths = math::round_f32(ctx.f0_hz * 10.0) as u16;
    let key = hash_effect_key(primitive, reskin_val, boost_q8, f0_tenths);
    if let Some(ms) = ctx.cache.get(key) {
        return ms;
    }
    let ms = primitive_duration_ms(primitive, &ctx.bank, &arr, eff_boost, ctx.f0_hz);
    ctx.cache.put(key, ms);
    ms
}

#[no_mangle]
pub unsafe extern "C" fn yas_vib_compose_init(
    cursor: *mut CompositionCursor,
    steps: *const ComposeStep,
    step_count: usize,
    knee: f32,
    boost: f32,
    now_ns: i64,
    reskin: *const i32,
) {
    if cursor.is_null() {
        return;
    }
    let ctx = GLOBAL_CTX.lock();
    let arr = if reskin.is_null() {
        [0i32; PRIM_RESKIN_COUNT]
    } else {
        *(reskin as *const [i32; PRIM_RESKIN_COUNT])
    };
    let eff_boost = if boost > 0.0 {
        boost * ctx.coil.boost_keep(now_ns)
    } else {
        0.0
    };
    let step_slice = if steps.is_null() || step_count == 0 {
        &[]
    } else {
        slice::from_raw_parts(steps, step_count)
    };
    (*cursor).init(step_slice, knee, eff_boost, &ctx.bank, &arr);
}

/// Renders up to `max_samples` (`<= SIH_BUF_DATA`) from `cursor`, integrates
/// coil heat via NEON, and quantizes directly into `dst_i8` via NEON.
#[no_mangle]
pub unsafe extern "C" fn yas_vib_compose_render_chunk(
    cursor: *mut CompositionCursor,
    reskin: *const i32,
    now_ns: i64,
    dst_i8: *mut i8,
    max_samples: usize,
) -> usize {
    if cursor.is_null() || dst_i8.is_null() || max_samples == 0 {
        return 0;
    }
    let mut ctx = GLOBAL_CTX.lock();
    let arr = if reskin.is_null() {
        [0i32; PRIM_RESKIN_COUNT]
    } else {
        *(reskin as *const [i32; PRIM_RESKIN_COUNT])
    };
    let cap = max_samples.min(SIH_BUF_DATA);
    let mut scratch = [0.0f32; SIH_BUF_DATA];
    let n = (*cursor).render_chunk(&ctx.bank, &arr, ctx.f0_hz, &mut scratch[..cap]);
    if n == 0 {
        return 0;
    }
    let heat_gain = ctx.coil.integrate(&scratch[..n], now_ns);
    let g = if (*cursor).stock_only != 0 {
        1.0
    } else {
        heat_gain
    };
    let out = slice::from_raw_parts_mut(dst_i8, n);
    quantize_f32_to_i8(&scratch[..n], g, out);
    n
}

#[no_mangle]
pub unsafe extern "C" fn yas_vib_follow_reset(state: *mut FollowState) {
    if !state.is_null() {
        (*state).reset();
    }
}

/// Renders one 5 ms (120-sample) Hentak follow chunk into `dst_i8`.
/// Returns `1` when silent long enough to stop (`>= 40 ms`), `0` otherwise.
#[no_mangle]
pub unsafe extern "C" fn yas_vib_follow_render_chunk(
    state: *mut FollowState,
    level: f32,
    knee: f32,
    now_ns: i64,
    dst_i8: *mut i8,
) -> i32 {
    if state.is_null() || dst_i8.is_null() {
        return 1;
    }
    let mut ctx = GLOBAL_CTX.lock();
    let f0_hz = ctx.f0_hz;
    let out = &mut *(dst_i8 as *mut [i8; FOLLOW_CHUNK_SAMPLES]);
    if (*state).render_and_quantize(level, knee, f0_hz, now_ns, &mut ctx.coil, out) {
        1
    } else {
        0
    }
}

#[no_mangle]
pub unsafe extern "C" fn yas_vib_ring_watch_reset(w: *mut RingWatch, stall_ns: i64, now_ns: i64) {
    if !w.is_null() {
        (*w).stall_ns = stall_ns;
        (*w).reset(now_ns);
    }
}

#[no_mangle]
pub unsafe extern "C" fn yas_vib_ring_watch_stalled(
    w: *mut RingWatch,
    pending: i32,
    now_ns: i64,
) -> i32 {
    if w.is_null() {
        return 0;
    }
    if (*w).is_stalled(pending, now_ns) {
        1
    } else {
        0
    }
}

#[no_mangle]
pub unsafe extern "C" fn yas_vib_ring_watch_queued(w: *mut RingWatch) {
    if !w.is_null() {
        (*w).on_queued();
    }
}

#[no_mangle]
pub unsafe extern "C" fn yas_vib_hit_detector_reset(d: *mut HentakHitDetector) {
    if !d.is_null() {
        (*d).reset();
    }
}

#[no_mangle]
pub unsafe extern "C" fn yas_vib_hit_detector_update(
    d: *mut HentakHitDetector,
    level: f32,
    now_ns: i64,
) -> i32 {
    if d.is_null() {
        return 0;
    }
    if (*d).update(level, now_ns) {
        1
    } else {
        0
    }
}

#[no_mangle]
pub unsafe extern "C" fn yas_vib_crc32c(init: u32, data: *const u8, len: usize) -> u32 {
    crc32c(init, slice_u8(data, len))
}

#[no_mangle]
pub unsafe extern "C" fn yas_vib_quantize_f32_to_i8(
    src: *const f32,
    len: usize,
    gain: f32,
    dst: *mut i8,
) {
    if src.is_null() || dst.is_null() || len == 0 {
        return;
    }
    quantize_f32_to_i8(
        slice::from_raw_parts(src, len),
        gain,
        slice::from_raw_parts_mut(dst, len),
    );
}

#[no_mangle]
pub unsafe extern "C" fn yas_vib_scale_clamp_f32(buf: *mut f32, len: usize, gain: f32) {
    if buf.is_null() || len == 0 {
        return;
    }
    scale_clamp_f32(slice::from_raw_parts_mut(buf, len), gain);
}

#[no_mangle]
pub unsafe extern "C" fn yas_vib_sum_squares_f32(src: *const f32, len: usize) -> f32 {
    if src.is_null() || len == 0 {
        return 0.0;
    }
    sum_squares_f32(slice::from_raw_parts(src, len))
}

// ---------------------------------------------------------------------------
// Host unit tests (`rust_test_host` / `rustc --test`)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bank::BANK_SAMPLE_RATE;
    use crate::math::{exp_neg_f32, sin_f32, PI};
    use crate::sih688x::{
        SihMmapBuf, PRIM_CLICK, PRIM_LIGHT_TICK, PRIM_LOW_TICK, PRIM_QUICK_FALL, PRIM_SLOW_RISE,
        PRIM_THUD, RAM_CLICK, RAM_HEAVY_CLICK, RAM_THUD, RAM_TICK, STRENGTH_LIGHT, STRENGTH_MEDIUM,
        STRENGTH_STRONG, TEXTURE_BASE_ID,
    };
    use crate::simd::{
        crc32c_scalar, dequantize_i8_to_f32, dequantize_i8_to_f32_scalar,
        quantize_f32_to_i8_scalar, scale_clamp_f32_scalar, sum_squares_f32_scalar,
    };
    use crate::synth::{synth_primitive_len, KNEE_NORMAL};

    #[test]
    fn test_sih_mmap_buf_abi_size() {
        assert_eq!(core::mem::size_of::<SihMmapBuf>(), 1024);
    }

    #[test]
    fn test_crc32c_known_vector() {
        // Standard RFC 3720 / iSCSI check value for "123456789" is 0xE3069283
        let check = crc32c(0, b"123456789");
        assert_eq!(check, 0xE306_9283);
        assert_eq!(check, crc32c_scalar(0, b"123456789"));
    }

    #[test]
    fn test_quantize_and_clamping() {
        let mut src = [0.0f32; 37];
        for (i, x) in src.iter_mut().enumerate() {
            *x = ((i as f32) - 18.0) * 0.1; // spans [-1.8, +1.8] to test saturation
        }
        let mut out_simd = [0i8; 37];
        let mut out_ref = [0i8; 37];
        quantize_f32_to_i8(&src, 1.0, &mut out_simd);
        quantize_f32_to_i8_scalar(&src, 1.0, &mut out_ref);
        assert_eq!(out_simd, out_ref);
        assert_eq!(out_simd[0], -127);
        assert_eq!(out_simd[18], 0);
        assert_eq!(out_simd[36], 127);
    }

    #[test]
    fn test_dequantize_and_scale_clamp_parity() {
        let mut pcm = [0i8; 35];
        for (i, x) in pcm.iter_mut().enumerate() {
            *x = ((i as i32) * 7 - 120).clamp(-127, 127) as i8;
        }
        let mut f_simd = [0.0f32; 35];
        let mut f_ref = [0.0f32; 35];
        dequantize_i8_to_f32(&pcm, 0.75, &mut f_simd);
        dequantize_i8_to_f32_scalar(&pcm, 0.75, &mut f_ref);
        for i in 0..35 {
            assert!((f_simd[i] - f_ref[i]).abs() < 1e-6);
        }

        let mut s_simd = f_simd;
        let mut s_ref = f_ref;
        scale_clamp_f32(&mut s_simd, 2.5);
        scale_clamp_f32_scalar(&mut s_ref, 2.5);
        for i in 0..35 {
            assert!((s_simd[i] - s_ref[i]).abs() < 1e-6);
            assert!(s_simd[i] >= -1.0 && s_simd[i] <= 1.0);
        }
    }

    #[test]
    fn test_sum_squares_parity() {
        let mut buf = [0.0f32; 53];
        for (i, x) in buf.iter_mut().enumerate() {
            *x = sin_f32((i as f32) * 0.23);
        }
        let a = sum_squares_f32(&buf);
        let b = sum_squares_f32_scalar(&buf);
        assert!((a - b).abs() < 1e-4, "a={a} b={b}");
    }

    #[test]
    fn test_math_accuracy() {
        for i in -100..=100 {
            let x = (i as f32) * 0.1;
            let err = (sin_f32(x) - x.sin()).abs();
            assert!(err < 1.5e-5, "sin({x}) err={err}");
        }
        for i in 0..=60 {
            let x = -(i as f32) * 0.25;
            let err = (exp_neg_f32(x) - x.exp()).abs();
            assert!(err < 1e-5, "exp({x}) err={err}");
        }
        assert!((sin_f32(PI * 0.5) - 1.0).abs() < 5e-6);
    }

    #[test]
    fn test_texture_bank_parse_and_boost() {
        // Build a synthetic aw8697_haptic.bin with base=0x0800 and 2 waves:
        // Header: [0..2]=checksum, [2..4]=0x0800, [4]=0x55
        // Table:  wave1=(0x0809, 0x0810) [8 bytes], wave2=(0x0811, 0x0818) [8 bytes]
        // File offset for addr A = 4 + (A - 0x0800) => 0x0809 -> offset 13.
        let mut bin = [0u8; 29];
        bin[2] = 0x08;
        bin[3] = 0x00;
        bin[4] = 0x55;
        // Entry 1: 0x0809 .. 0x0810
        bin[5..7].copy_from_slice(&0x0809u16.to_be_bytes());
        bin[7..9].copy_from_slice(&0x0810u16.to_be_bytes());
        // Entry 2: 0x0811 .. 0x0818
        bin[9..11].copy_from_slice(&0x0811u16.to_be_bytes());
        bin[11..13].copy_from_slice(&0x0818u16.to_be_bytes());
        // Wave 1 samples (offset 13..21): has negative -> positive zero crossing at index 4
        let w1: [i8; 8] = [10, 50, -30, -10, 20, 60, -20, 0];
        for (i, &s) in w1.iter().enumerate() {
            bin[13 + i] = s as u8;
        }
        // Wave 2 samples (offset 21..29)
        let w2: [i8; 8] = [127, 0, -127, 0, 64, 0, -64, 0];
        for (i, &s) in w2.iter().enumerate() {
            bin[21 + i] = s as u8;
        }

        let mut bank = TextureBank::empty();
        assert_eq!(bank.parse_into(&bin), 2);
        assert_eq!(bank.crc32c_digest, crc32c(0, &bin));
        assert_eq!(bank.wave_pcm(1), &w1);
        assert_eq!(bank.wave_pcm(2), &w2);
        assert_eq!(bank.wave_desc(1).unwrap().splice, 7);
        // Unboosted render
        let mut out = [0.0f32; 8];
        assert_eq!(bank.render_chunk(1, 1.0, 0.0, 170.0, 0, &mut out), 8);
        assert!((out[1] - 50.0 / 127.0).abs() < 1e-5);
        // Boosted render appends cycles after splice=4
        let blen = bank.boosted_len(1, 1.0, 170.0);
        assert!(blen > 4 + (BANK_SAMPLE_RATE / 170));
    }

    #[test]
    fn test_ram_mapping_and_strength_scaling() {
        let reskin = [0i32; PRIM_RESKIN_COUNT];
        assert_eq!(ram_id_for_primitive(PRIM_CLICK, &reskin), RAM_CLICK);
        assert_eq!(ram_id_for_primitive(PRIM_LIGHT_TICK, &reskin), RAM_TICK);
        assert_eq!(ram_id_for_primitive(PRIM_LOW_TICK, &reskin), RAM_TICK);
        assert_eq!(ram_id_for_primitive(PRIM_THUD, &reskin), RAM_THUD);
        assert_eq!(ram_id_for_primitive(PRIM_QUICK_FALL, &reskin), RAM_HEAVY_CLICK);
        assert_eq!(ram_id_for_primitive(PRIM_SLOW_RISE, &reskin), -1);
        assert_eq!(ram_id_for_primitive(TEXTURE_BASE_ID + 1, &reskin), 0);
        assert_eq!(ram_id_for_primitive(TEXTURE_BASE_ID + 11, &reskin), -1);

        assert_eq!(strength_to_ff_magnitude(STRENGTH_LIGHT), 0x3FFF);
        assert_eq!(strength_to_ff_magnitude(STRENGTH_MEDIUM), 0x5FFF);
        assert_eq!(strength_to_ff_magnitude(STRENGTH_STRONG), 0x7FFF);
        assert_eq!(strength_to_ff_magnitude(99), -1);

        assert_eq!(parse_boost_volts(b"drv_vboost = 92\n"), 9.2);
        assert_eq!(parse_boost_volts(b"bad"), 9.2);
        assert_eq!(parse_f0_tenths(1714), 171.4);
        assert_eq!(parse_f0_tenths(500), 170.0);
    }

    #[test]
    fn test_composition_streaming_and_coil_throttling() {
        let bank = TextureBank::empty();
        let reskin = [0i32; PRIM_RESKIN_COUNT];
        let mut cursor = CompositionCursor::empty();
        let steps = [
            ComposeStep {
                delay_ms: 5,
                primitive: PRIM_CLICK,
                scale: 1.0,
            },
            ComposeStep {
                delay_ms: 0,
                primitive: PRIM_THUD,
                scale: 0.8,
            },
        ];
        cursor.init(&steps, KNEE_NORMAL, 0.0, &bank, &reskin);

        let expected_samples = 5 * BANK_SAMPLE_RATE / 1000
            + synth_primitive_len(PRIM_CLICK, 170.0)
            + synth_primitive_len(PRIM_THUD, 170.0);

        let mut total = 0usize;
        let mut buf = [0.0f32; 256];
        loop {
            let n = cursor.render_chunk(&bank, &reskin, 170.0, &mut buf);
            if n == 0 {
                break;
            }
            total += n;
        }
        assert_eq!(total, expected_samples);

        // Coil thermal throttling test: sustained full-scale signal heats coil > 25C
        let mut coil = CoilModel::new(9.2, 0);
        let full = [1.0f32; 1000];
        let mut gain = 1.0f32;
        for step in 0..40 {
            gain = coil.integrate(&full, step * 41_666_667);
        }
        assert!(coil.coil_c > 25.0);
        assert!(gain < 1.0 && gain >= 0.35);
    }

    #[test]
    fn test_effect_cache_and_ring_watch() {
        let mut cache = EffectDurationCache::new();
        let k1 = hash_effect_key(PRIM_CLICK, 0, 0, 1714);
        assert_eq!(cache.get(k1), None);
        cache.put(k1, 18);
        assert_eq!(cache.get(k1), Some(18));
        cache.invalidate();
        assert_eq!(cache.get(k1), None);

        let mut watch = RingWatch::new(50_000_000);
        watch.reset(100_000_000);
        watch.on_queued();
        assert!(!watch.is_stalled(1, 120_000_000));
        assert!(watch.is_stalled(1, 160_000_000));

        let mut hit = HentakHitDetector::new();
        assert!(hit.update(0.6, 50_000_000));
        // Refractory window blocks immediate second hit
        assert!(!hit.update(0.95, 60_000_000));
        assert!(!hit.update(0.1, 70_000_000));
        assert!(hit.update(0.7, 90_000_000));
    }
}
